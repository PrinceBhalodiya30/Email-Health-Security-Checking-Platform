import { domainToASCII } from 'node:url';
import { Injectable } from '@nestjs/common';
import { InvalidEmailError } from '../domain/auth.errors';

export interface NormalisedEmail {
  email: string;
  localPart: string;
  domain: string;
}

const LOCAL_PART_REGEX =
  /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

@Injectable()
export class EmailNormalisationService {
  normalise(rawInput: string): NormalisedEmail {
    if (typeof rawInput !== 'string') {
      throw new InvalidEmailError();
    }

    const trimmed = rawInput.trim();
    if (trimmed.length === 0 || trimmed.length > 254) {
      throw new InvalidEmailError();
    }

    const atIndex = trimmed.lastIndexOf('@');
    if (atIndex <= 0 || atIndex === trimmed.length - 1) {
      throw new InvalidEmailError();
    }

    const localPart = trimmed.slice(0, atIndex);
    const rawDomain = trimmed.slice(atIndex + 1);

    // Reject multiple @ or unquoted whitespace
    if (localPart.includes('@') || /\s/.test(trimmed)) {
      throw new InvalidEmailError();
    }

    // Preserve plus-addressing and local-part characters without unsafe stripping
    if (localPart.length > 64 || !LOCAL_PART_REGEX.test(localPart)) {
      throw new InvalidEmailError();
    }

    const asciiDomain = domainToASCII(rawDomain).trim().toLowerCase();
    if (
      !asciiDomain ||
      asciiDomain.length > 253 ||
      !asciiDomain.includes('.')
    ) {
      throw new InvalidEmailError();
    }

    const labels = asciiDomain.split('.');
    if (labels.some((label) => !DOMAIN_LABEL_REGEX.test(label))) {
      throw new InvalidEmailError();
    }

    const tld = labels.at(-1) ?? '';
    if (tld.length < 2 || /^\d+$/.test(tld)) {
      throw new InvalidEmailError();
    }

    return {
      email: `${localPart}@${asciiDomain}`,
      localPart,
      domain: asciiDomain,
    };
  }
}
