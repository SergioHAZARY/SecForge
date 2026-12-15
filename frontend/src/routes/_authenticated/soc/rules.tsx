import { createFileRoute } from '@tanstack/react-router'
import { RequireSoc } from '@/components/secforge/guards'
import { RulesPage } from '@/features/soc/rules'

export const Route = createFileRoute('/_authenticated/soc/rules')({
  component: () => (
    <RequireSoc level={3}>
      <RulesPage />
    </RequireSoc>
  ),
})
