import { createFileRoute } from '@tanstack/react-router'
import { RequireAdmin } from '@/components/secforge/guards'
import { UsersPage } from '@/features/users'

export const Route = createFileRoute('/_authenticated/users')({
  component: () => (
    <RequireAdmin>
      <UsersPage />
    </RequireAdmin>
  ),
})
