import {
  Activity,
  BellRing,
  Crosshair,
  FileInput,
  FolderGit2,
  LayoutDashboard,
  Newspaper,
  Radar,
  ScanSearch,
  ScrollText,
  Settings,
  Siren,
  Users,
} from 'lucide-react'
import { socLevel, useAuthStore } from '@/stores/auth-store'
import { useI18n } from '@/lib/i18n'
import { type NavGroup } from './types'

/** Menu latéral : construit selon le rôle et le niveau SOC (N1/N2/N3) de l'utilisateur. */
export function useNavGroups(): NavGroup[] {
  const { t } = useI18n()
  const user = useAuthStore((s) => s.auth.user)
  const level = socLevel(user)
  const groups: NavGroup[] = [
    {
      title: t('nav.general'),
      items: [
        { title: t('nav.dashboard'), url: '/', icon: LayoutDashboard },
        { title: t('nav.projects'), url: '/projects', icon: FolderGit2 },
        { title: t('nav.scans'), url: '/scans', icon: ScanSearch },
        { title: t('nav.veille'), url: '/veille', icon: Newspaper },
      ],
    },
  ]
  if (level >= 1) {
    const soc: NavGroup['items'] = [
      { title: t('nav.socOverview'), url: '/soc', icon: Activity },
      { title: t('nav.alerts'), url: '/soc/alerts', icon: BellRing },
    ]
    if (level >= 2)
      soc.push({
        title: t('nav.incidents'),
        url: '/soc/incidents',
        icon: Siren,
      })
    if (level >= 3) {
      soc.push({ title: t('nav.rules'), url: '/soc/rules', icon: ScrollText })
      soc.push({
        title: t('nav.hunting'),
        url: '/soc/hunting',
        icon: Crosshair,
      })
    }
    soc.push({ title: t('nav.ingest'), url: '/soc/ingest', icon: FileInput })
    groups.push({ title: t('nav.soc'), items: soc })
  }
  const admin: NavGroup['items'] = [
    { title: t('nav.settings'), url: '/settings', icon: Settings },
  ]
  if (user?.role === 'admin')
    admin.unshift({ title: t('nav.users'), url: '/users', icon: Users })
  groups.push({ title: t('nav.admin'), items: admin })
  return groups
}

export const SOC_ICON = Radar
