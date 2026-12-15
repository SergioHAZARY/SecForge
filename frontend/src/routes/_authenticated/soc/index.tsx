import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { SocOverview } from '@/features/soc/overview'

export const Route = createFileRoute('/_authenticated/soc/')({
  component: () => (
    <RequireSoc level={1}>
      <SocOverview />
    </RequireSoc>
  ),
})
