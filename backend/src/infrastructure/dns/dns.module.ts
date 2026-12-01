import { Global, Module } from '@nestjs/common';
import { DNS_RESOLVER } from './dns-resolver.interface';
import { NodeDnsAdapter } from './node-dns.adapter';

@Global()
@Module({
  providers: [
    {
      provide: DNS_RESOLVER,
      useClass: NodeDnsAdapter,
    },
  ],
  exports: [DNS_RESOLVER],
})
export class DnsModule {}
