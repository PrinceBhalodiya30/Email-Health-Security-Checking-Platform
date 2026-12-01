import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsNotEmpty, IsOptional, IsString, MaxLength } from 'class-validator';

export class CreatePublicScanDto {
  @ApiProperty({
    example: 'example.com',
    description: 'Public domain name to scan (without scheme or path)',
  })
  @IsString()
  @IsNotEmpty()
  @MaxLength(255)
  domain!: string;

  @ApiPropertyOptional({
    description: 'Optional CAPTCHA token when challenge protection is enabled',
  })
  @IsString()
  @IsOptional()
  @MaxLength(2048)
  captchaToken?: string;
}
