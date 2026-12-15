import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { HuntingPage } from '@/features/soc/hunting'

export const Route = createFileRoute('/_authenticated/soc/hunting')({
  component: () => (
    <RequireSoc level={3}>
      <HuntingPage />
    </RequireSoc>
  ),
})
