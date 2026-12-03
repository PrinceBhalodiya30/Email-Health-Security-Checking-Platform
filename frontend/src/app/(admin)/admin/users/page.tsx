'use client';

import { AdminShell } from '@/components/layout/admin-shell';
import { AdminUsersManagement } from '@/features/admin/components/admin-users-management';

export default function AdminUsersPage() {
  return (
    <AdminShell title="Users & Platform Roles">
      {({ user }) => <AdminUsersManagement currentUser={user} />}
    </AdminShell>
  );
}
