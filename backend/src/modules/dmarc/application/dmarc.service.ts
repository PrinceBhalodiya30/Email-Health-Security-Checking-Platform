import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { DomainVerificationService } from '../../domains/application/domain-verification.service';
import { DmarcXmlParserService } from './dmarc-xml-parser.service';

@Injectable()
export class DmarcService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly xmlParser: DmarcXmlParserService,
    private readonly domainVerification: DomainVerificationService,
  ) {}

  async ingestReport(input: {
    organisationId: string;
    domainId: string;
    userId: string;
    payload: Buffer;
    isGzip: boolean;
  }) {
    await this.domainVerification.assertDomainVerified(
      input.domainId,
      input.organisationId,
    );

    const domainRow = await this.prisma.domains.findFirst({
      where: {
        id: input.domainId,
        organisation_id: input.organisationId,
        deleted_at: null,
      },
    });
    if (!domainRow) {
      throw new NotFoundException('Managed domain not found.');
    }

    const parsed = this.xmlParser.parseBuffer(input.payload, input.isGzip);
    if (parsed.domain.toLowerCase() !== domainRow.name.toLowerCase()) {
      throw new BadRequestException(
        `Report domain (${parsed.domain}) does not match target managed domain (${domainRow.name}).`,
      );
    }

    const existing = await this.prisma.dmarc_reports.findFirst({
      where: {
        domain: domainRow.name,
        org_name: parsed.orgName,
        report_id: parsed.reportId,
      },
    });
    if (existing) {
      throw new ConflictException(
        'Duplicate DMARC report: this report_id from this reporting organisation was already ingested.',
      );
    }

    const totalCount = parsed.records.reduce((acc, r) => acc + r.count, 0);
    const alignedCount = parsed.records
      .filter((r) => r.dkimAligned || r.spfAligned)
      .reduce((acc, r) => acc + r.count, 0);
    const failedCount = totalCount - alignedCount;
    const now = new Date();

    const created = await this.prisma.$transaction(async (tx) => {
      const report = await tx.dmarc_reports.create({
        data: {
          domain_id: domainRow.id,
          domain: domainRow.name,
          org_name: parsed.orgName,
          report_id: parsed.reportId,
          date_begin: parsed.dateBegin,
          date_end: parsed.dateEnd,
          policy: parsed.policy,
          record_count: totalCount,
          aligned_count: alignedCount,
          failed_count: failedCount,
          raw_xml: null,
          raw_purged_at: now,
          processed_at: now,
        },
      });

      if (parsed.records.length > 0) {
        await tx.dmarc_report_records.createMany({
          data: parsed.records.map((r) => ({
            dmarc_report_id: report.id,
            source_ip: r.sourceIp,
            count: r.count,
            disposition: r.disposition,
            dkim_aligned: r.dkimAligned,
            spf_aligned: r.spfAligned,
            dkim_result: r.dkimResult,
            spf_result: r.spfResult,
            dkim_domain: r.dkimDomain,
            dkim_selector: r.dkimSelector,
            spf_domain: r.spfDomain,
            header_from: r.headerFrom,
            envelope_from: r.envelopeFrom,
            is_suspicious: !r.dkimAligned && !r.spfAligned,
          })),
        });
      }

      await tx.audit_logs.create({
        data: {
          actor_user_id: input.userId,
          organisation_id: input.organisationId,
          action: 'dmarc.report_ingested',
          entity_type: 'dmarc_report',
          entity_id: report.id,
          after: {
            domain: domainRow.name,
            orgName: parsed.orgName,
            reportId: parsed.reportId,
            totalCount,
          },
        },
      });

      return report;
    });

    return {
      id: created.id,
      domain: created.domain,
      orgName: created.org_name,
      reportId: created.report_id,
      recordCount: created.record_count,
      alignedCount: created.aligned_count,
      failedCount: created.failed_count,
    };
  }

  async getSummary(
    organisationId: string,
    domainId: string,
    { page, limit }: { page: number; limit: number } = { page: 1, limit: 20 },
  ) {
    const domainRow = await this.prisma.domains.findFirst({
      where: {
        id: domainId,
        organisation_id: organisationId,
        deleted_at: null,
      },
    });
    if (!domainRow) {
      throw new NotFoundException('Managed domain not found.');
    }

    const reports = await this.prisma.dmarc_reports.findMany({
      where: { domain_id: domainRow.id },
      orderBy: { date_begin: 'desc' },
      include: { dmarc_report_records: true },
    });

    const totalMessages = reports.reduce((acc, r) => acc + r.record_count, 0);
    const alignedMessages = reports.reduce(
      (acc, r) => acc + r.aligned_count,
      0,
    );
    const failedMessages = reports.reduce((acc, r) => acc + r.failed_count, 0);

    const dispositions = { NONE: 0, QUARANTINE: 0, REJECT: 0 };
    const ipTotals = new Map<
      string,
      { sourceIp: string; count: number; unalignedCount: number }
    >();

    for (const rep of reports) {
      for (const rec of rep.dmarc_report_records) {
        dispositions[rec.disposition] += rec.count;
        const entry = ipTotals.get(rec.source_ip) ?? {
          sourceIp: rec.source_ip,
          count: 0,
          unalignedCount: 0,
        };
        entry.count += rec.count;
        if (!rec.dkim_aligned && !rec.spf_aligned) {
          entry.unalignedCount += rec.count;
        }
        ipTotals.set(rec.source_ip, entry);
      }
    }

    const fullSorted = [...ipTotals.values()].sort((a, b) => b.count - a.count);
    const sources = {
      items: fullSorted
        .slice((page - 1) * limit, (page - 1) * limit + limit)
        .map((s) => ({
          ...s,
          requiresInvestigation: s.unalignedCount > 0,
        })),
      total: fullSorted.length,
      page,
      limit,
    };

    return {
      domainId: domainRow.id,
      domain: domainRow.name,
      reportCount: reports.length,
      totalMessages,
      alignedMessages,
      failedMessages,
      alignmentRatePercent:
        totalMessages > 0
          ? Math.round((alignedMessages / totalMessages) * 100)
          : null,
      dispositions,
      sources,
      limitation:
        'DMARC aggregate statistics reflect only reports submitted by participating receiving providers. Unaligned or unfamiliar source IPs are signals for investigation, not proof of malicious intent.',
    };
  }
}
