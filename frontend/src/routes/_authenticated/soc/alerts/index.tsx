import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { AlertsPage } from '@/features/soc/alerts'

export const Route = createFileRoute('/_authenticated/soc/alerts/')({
  component: () => (
    <RequireSoc level={1}>
      <AlertsPage />
    </RequireSoc>
  ),
})
