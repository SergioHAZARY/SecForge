import { cn } from '@/lib/utils'

type FooterProps = React.ComponentProps<'footer'>

export function Footer({ className, ...props }: FooterProps) {
  return (
    <footer
      className={cn(
        'mt-auto shrink-0 border-t px-4 py-4 text-center text-sm text-muted-foreground',
        className
      )}
      {...props}
    >
      <span>&copy; {new Date().getFullYear()} SecForge — MIT</span>
      <span>
        {' '}
        &bull; UI :{' '}
        <a
          href='https://github.com/satnaing/shadcn-admin'
          target='_blank'
          rel='noopener noreferrer'
          className='font-medium text-foreground underline-offset-4 hover:underline'
        >
          shadcn-admin
        </a>{' '}
        (Sat Naing, MIT)
      </span>
    </footer>
  )
}
