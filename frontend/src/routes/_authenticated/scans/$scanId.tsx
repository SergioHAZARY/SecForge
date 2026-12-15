import { createFileRoute } from '@tanstack/react-router'
import { ScanDetailPage } from '@/features/scans/scan-detail'

export const Route = createFileRoute('/_authenticated/scans/$scanId')({
  component: function ScanRoute() {
    const { scanId } = Route.useParams()
    return <ScanDetailPage key={scanId} scanId={scanId} />
  },
})
