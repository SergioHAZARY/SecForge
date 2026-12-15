import { useState } from 'react'
import { z } from 'zod'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Loader2, Plus, ScanSearch } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'

/** Validation côté client (confort) ; la validation anti-SSRF faisant foi est côté serveur. */
const repoUrlSchema = z
  .string()
  .trim()
  .max(512)
  .regex(/^(https|git):\/\/[^\s/@]+\/[^\s]+$/, 'https://host/owner/repo')

const schema = z.object({
  repo_url: repoUrlSchema,
  ref: z
    .string()
    .trim()
    .max(200)
    .regex(/^$|^(?!-)[A-Za-z0-9._/+-]+$/, 'ref')
    .optional(),
})

export function NewScanDialog({ defaultUrl }: { defaultUrl?: string }) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()
  const qc = useQueryClient()
  const form = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { repo_url: defaultUrl ?? '', ref: '' },
  })
  const mutation = useMutation({
    mutationFn: (v: z.infer<typeof schema>) =>
      api.submitScan(v.repo_url, v.ref),
    onSuccess: (scan) => {
      toast.success(t('scan.queued'))
      setOpen(false)
      form.reset()
      qc.invalidateQueries({ queryKey: ['scans'] })
      qc.invalidateQueries({ queryKey: ['dashboard'] })
      navigate({ to: '/scans/$scanId', params: { scanId: scan.id } })
    },
  })

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>
          <Plus /> {t('scan.new')}
        </Button>
      </DialogTrigger>
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle className='flex items-center gap-2'>
            <ScanSearch className='size-5' /> {t('scan.new')}
          </DialogTitle>
          <DialogDescription>{t('scan.newDesc')}</DialogDescription>
        </DialogHeader>
        <Form {...form}>
          <form
            id='new-scan'
            onSubmit={form.handleSubmit((v) => mutation.mutate(v))}
            className='grid gap-3'
          >
            <FormField
              control={form.control}
              name='repo_url'
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('scan.repoUrl')}</FormLabel>
                  <FormControl>
                    <Input
                      placeholder='https://github.com/OWASP/NodeGoat.git'
                      autoComplete='off'
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name='ref'
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('scan.ref')}</FormLabel>
                  <FormControl>
                    <Input placeholder='main' autoComplete='off' {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </form>
        </Form>
        <DialogFooter>
          <Button form='new-scan' type='submit' disabled={mutation.isPending}>
            {mutation.isPending ? (
              <Loader2 className='animate-spin' />
            ) : (
              <ScanSearch />
            )}
            {t('scan.submit')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
