import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsOptional, IsString, MaxLength } from 'class-validator';

export class AddDomainDto {
  @ApiProperty({ example: 'mystore.com' })
  @IsString()
  @MaxLength(253)
  domain!: string;

  @ApiPropertyOptional({ example: 'Cloudflare' })
  @IsOptional()
  @IsString()
  @MaxLength(100)
  dnsProvider?: string;

  @ApiPropertyOptional({ example: 'Google Workspace' })
  @IsOptional()
  @IsString()
  @MaxLength(100)
  mailProvider?: string;
}

export class UpdateDomainMetadataDto {
  @ApiPropertyOptional({ example: 'Cloudflare' })
  @IsOptional()
  @IsString()
  @MaxLength(100)
  dnsProvider?: string;

  @ApiPropertyOptional({ example: 'Google Workspace' })
  @IsOptional()
  @IsString()
  @MaxLength(100)
  mailProvider?: string;
}
