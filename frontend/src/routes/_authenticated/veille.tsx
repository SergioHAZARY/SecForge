import { createFileRoute } from '@tanstack/react-router'
import { VeillePage } from '@/features/veille'

export const Route = createFileRoute('/_authenticated/veille')({
  component: VeillePage,
})
