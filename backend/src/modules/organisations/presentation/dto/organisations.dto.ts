import { ApiProperty } from '@nestjs/swagger';
import { Expose } from 'class-transformer';
import { IsIn, IsString, MaxLength, MinLength } from 'class-validator';

export class CreateOrganisationDto {
  @ApiProperty({ example: 'Acme Storefront Ltd' })
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  name!: string;
}

export class UpdateOrganisationDto {
  @ApiProperty({ example: 'Acme Storefront Global' })
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  name!: string;
}

export class UpdateMemberRoleDto {
  @ApiProperty({ enum: ['OWNER', 'ADMIN', 'MEMBER', 'VIEWER'] })
  @IsIn(['OWNER', 'ADMIN', 'MEMBER', 'VIEWER'])
  role!: 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER';
}

export class CreateInvitationDto {
  @ApiProperty({ example: 'teammate@mystore.com' })
  @IsString()
  @MaxLength(254)
  email!: string;

  @ApiProperty({ enum: ['ADMIN', 'MEMBER', 'VIEWER'] })
  @IsIn(['ADMIN', 'MEMBER', 'VIEWER'])
  role!: 'ADMIN' | 'MEMBER' | 'VIEWER';
}

export class AcceptInvitationDto {
  @ApiProperty()
  @IsString()
  @MinLength(20)
  @MaxLength(256)
  token!: string;
}

export class OrganisationViewDto {
  @Expose()
  id!: string;

  @Expose()
  name!: string;

  @Expose()
  role!: string;

  @Expose()
  createdAt!: string;
}

export class OrganisationMemberViewDto {
  @Expose()
  id!: string;

  @Expose()
  userId!: string;

  @Expose()
  email!: string;

  @Expose()
  name!: string | null;

  @Expose()
  role!: string;

  @Expose()
  joinedAt!: string;
}

export class InvitationViewDto {
  @Expose()
  id!: string;

  @Expose()
  organisationId!: string;

  @Expose()
  email!: string;

  @Expose()
  role!: string;

  @Expose()
  expiresAt!: string;
}
