-- Remove unused PARTNER and SUPPORT values from user_role enum
CREATE TYPE "user_role_new" AS ENUM ('USER', 'ADMIN');
ALTER TABLE "users" ALTER COLUMN "role" DROP DEFAULT;
ALTER TABLE "users" ALTER COLUMN "role" TYPE "user_role_new" USING ("role"::text::"user_role_new");
ALTER TABLE "users" ALTER COLUMN "role" SET DEFAULT 'USER'::"user_role_new";
DROP TYPE "user_role";
ALTER TYPE "user_role_new" RENAME TO "user_role";
