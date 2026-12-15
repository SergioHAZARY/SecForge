import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { IncidentDetailPage } from '@/features/soc/incidents'

export const Route = createFileRoute(
  '/_authenticated/soc/incidents/$incidentId'
)({
  component: function IncidentRoute() {
    const { incidentId } = Route.useParams()
    return (
      <RequireSoc level={2}>
        <IncidentDetailPage incidentId={incidentId} />
      </RequireSoc>
    )
  },
})
