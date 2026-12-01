import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsBoolean,
  IsNotEmpty,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';

export class EnqueuePingDto {
  @ApiProperty({ example: 'hello-worker' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(200)
  message!: string;

  @ApiPropertyOptional({ example: 'ping-123' })
  @IsString()
  @IsOptional()
  @MaxLength(128)
  idempotencyKey?: string;

  @ApiPropertyOptional({ example: false })
  @IsBoolean()
  @IsOptional()
  simulateFailure?: boolean;

  @ApiPropertyOptional({ example: false })
  @IsBoolean()
  @IsOptional()
  permanentFailure?: boolean;
}
