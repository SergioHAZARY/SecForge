import { useState } from 'react'
import { z } from 'zod'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { Loader2, LogIn } from 'lucide-react'
import { toast } from 'sonner'
import { useAuthStore } from '@/stores/auth-store'
import { api, apiErrorMessage } from '@/lib/api'
import { translate, useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/password-input'
import { AuthLayout } from '../auth-layout'
import { safeRedirect } from '../redirect'

const schema = z.object({ email: z.email(), password: z.string().min(1) })

export function SignIn() {
  const { redirect } = useSearch({ from: '/(auth)/sign-in' })
  const { t, setLang } = useI18n()
  const navigate = useNavigate()
  const { auth } = useAuthStore()
  const [loading, setLoading] = useState(false)
  const form = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { email: '', password: '' },
  })

  async function onSubmit(data: z.infer<typeof schema>) {
    setLoading(true)
    try {
      const tokens = await api.login(data.email, data.password)
      auth.setTokens(tokens.access_token, tokens.refresh_token)
      const me = await api.me()
      auth.setUser(me)
      setLang(me.locale)
      toast.success(
        translate(me.locale, 'auth.welcome', { name: me.full_name || me.email })
      )
      navigate({ to: safeRedirect(redirect), replace: true })
    } catch (error) {
      toast.error(apiErrorMessage(error, t('error.generic')))
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthLayout>
      <Card className='w-full max-w-sm gap-4'>
        <CardHeader>
          <CardTitle className='text-lg tracking-tight'>
            {t('auth.signIn')}
          </CardTitle>
          <CardDescription>
            {t('auth.signInDesc')} {t('auth.noAccount')}{' '}
            <Link
              to='/sign-up'
              className='underline underline-offset-4 hover:text-primary'
            >
              {t('auth.signUp')}
            </Link>
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Form {...form}>
            <form onSubmit={form.handleSubmit(onSubmit)} className='grid gap-3'>
              <FormField
                control={form.control}
                name='email'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('auth.email')}</FormLabel>
                    <FormControl>
                      <Input
                        autoComplete='username'
                        placeholder='analyste@entreprise.fr'
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name='password'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('auth.password')}</FormLabel>
                    <FormControl>
                      <PasswordInput
                        autoComplete='current-password'
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <Button type='submit' className='mt-2' disabled={loading}>
                {loading ? <Loader2 className='animate-spin' /> : <LogIn />}
                {t('auth.signIn')}
              </Button>
            </form>
          </Form>
        </CardContent>
      </Card>
    </AuthLayout>
  )
}
