import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Expose, Type } from 'class-transformer';
import { IsOptional, IsString, MaxLength } from 'class-validator';

export class RequestMagicLinkDto {
  @ApiProperty({ example: 'seller@mystore.com' })
  @IsString()
  @MaxLength(254)
  email!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(4096)
  captchaToken?: string;
}

export class VerifyMagicLinkDto {
  @ApiPropertyOptional({ description: 'Opaque magic-link token from email' })
  @IsOptional()
  @IsString()
  @MaxLength(256)
  token?: string;

  @ApiPropertyOptional({ example: 'seller@mystore.com' })
  @IsOptional()
  @IsString()
  @MaxLength(254)
  email?: string;

  @ApiPropertyOptional({ example: '123456' })
  @IsOptional()
  @IsString()
  @MaxLength(12)
  otp?: string;
}

export class AuthMembershipSummaryDto {
  @Expose()
  organisationId!: string;

  @Expose()
  organisationName!: string;

  @Expose()
  role!: string;
}

export class AuthUserViewDto {
  @Expose()
  id!: string;

  @Expose()
  email!: string;

  @Expose()
  name!: string | null;

  @Expose()
  companyName!: string | null;

  @Expose()
  platformRole!: string;

  @Expose()
  activeOrganisationId!: string | null;

  @Expose()
  defaultOrganisationId!: string | null;

  @Expose()
  emailVerifiedAt!: string | null;

  @Expose()
  @Type(() => AuthMembershipSummaryDto)
  memberships?: AuthMembershipSummaryDto[];
}
