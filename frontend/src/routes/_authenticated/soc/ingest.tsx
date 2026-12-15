import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { IngestPage } from '@/features/soc/hunting'

export const Route = createFileRoute('/_authenticated/soc/ingest')({
  component: () => (
    <RequireSoc level={1}>
      <IngestPage />
    </RequireSoc>
  ),
})
