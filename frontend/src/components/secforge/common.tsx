import { Languages, ShieldHalf } from 'lucide-react'
import { useI18n, type Lang } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfigDrawer } from '@/components/config-drawer'
import { Header } from '@/components/layout/header'
import { ProfileDropdown } from '@/components/profile-dropdown'
import { Search } from '@/components/search'
import { ThemeSwitch } from '@/components/theme-switch'

export function SecForgeLogo({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        'flex aspect-square size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground',
        className
      )}
    >
      <ShieldHalf className='size-5' />
    </div>
  )
}

export function LanguageSwitch() {
  const { lang, setLang, t } = useI18n()
  const labels: Record<Lang, string> = { fr: 'Français', en: 'English' }
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button
          variant='ghost'
          size='sm'
          className='gap-1 font-mono uppercase'
          aria-label={t('common.language')}
        >
          <Languages className='size-4' />
          {lang}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align='end'>
        {(Object.keys(labels) as Lang[]).map((l) => (
          <DropdownMenuItem
            key={l}
            onClick={() => setLang(l)}
            className={cn(l === lang && 'font-semibold')}
          >
            {labels[l]}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** En-tête standard des pages authentifiées (recherche, langue, thème, profil). */
export function AppHeader() {
  const { t } = useI18n()
  return (
    <Header fixed>
      <Search placeholder={t('common.search')} />
      <div className='ms-auto flex items-center gap-2'>
        <LanguageSwitch />
        <ThemeSwitch />
        <ConfigDrawer />
        <ProfileDropdown />
      </div>
    </Header>
  )
}

export function PageTitle({
  title,
  subtitle,
  actions,
}: {
  title: string
  subtitle?: string
  actions?: React.ReactNode
}) {
  return (
    <div className='mb-4 flex flex-wrap items-end justify-between gap-3'>
      <div>
        <h1 className='text-2xl font-bold tracking-tight'>{title}</h1>
        {subtitle && <p className='text-muted-foreground'>{subtitle}</p>}
      </div>
      {actions && (
        <div className='flex flex-wrap items-center gap-2'>{actions}</div>
      )}
    </div>
  )
}

export function StatCard({
  title,
  value,
  hint,
  icon: Icon,
  valueClassName,
}: {
  title: string
  value: React.ReactNode
  hint?: React.ReactNode
  icon?: React.ElementType
  valueClassName?: string
}) {
  return (
    <Card className='gap-2'>
      <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-0'>
        <CardTitle className='text-sm font-medium text-muted-foreground'>
          {title}
        </CardTitle>
        {Icon && <Icon className='size-4 text-muted-foreground' />}
      </CardHeader>
      <CardContent>
        <div className={cn('text-2xl font-bold', valueClassName)}>{value}</div>
        {hint && <p className='text-xs text-muted-foreground'>{hint}</p>}
      </CardContent>
    </Card>
  )
}

export function Section({
  title,
  description,
  children,
  className,
  actions,
}: {
  title: string
  description?: string
  children: React.ReactNode
  className?: string
  actions?: React.ReactNode
}) {
  return (
    <Card className={className}>
      <CardHeader className='flex flex-row items-start justify-between gap-2'>
        <div className='space-y-1'>
          <CardTitle>{title}</CardTitle>
          {description && <CardDescription>{description}</CardDescription>}
        </div>
        {actions}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  )
}

export function LoadingBlock({ rows = 4 }: { rows?: number }) {
  return (
    <div className='space-y-2'>
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className='h-8 w-full' />
      ))}
    </div>
  )
}

export function EmptyState({ message }: { message: string }) {
  return (
    <p className='py-8 text-center text-sm text-muted-foreground'>{message}</p>
  )
}

export function CodeBlock({
  value,
  className,
}: {
  value: unknown
  className?: string
}) {
  const text =
    typeof value === 'string' ? value : JSON.stringify(value, null, 2)
  return (
    <pre
      className={cn(
        'max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs leading-relaxed',
        className
      )}
    >
      {text}
    </pre>
  )
}
