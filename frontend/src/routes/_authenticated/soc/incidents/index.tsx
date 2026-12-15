import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { IncidentsPage } from '@/features/soc/incidents'

export const Route = createFileRoute('/_authenticated/soc/incidents/')({
  component: () => (
    <RequireSoc level={2}>
      <IncidentsPage />
    </RequireSoc>
  ),
})
