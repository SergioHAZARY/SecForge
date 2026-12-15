import { StrictMode } from 'react'
import ReactDOM from 'react-dom/client'
import { AxiosError } from 'axios'
import {
  MutationCache,
  QueryCache,
  QueryClient,
  QueryClientProvider,
} from '@tanstack/react-query'
import { RouterProvider, createRouter } from '@tanstack/react-router'
import { toast } from 'sonner'
import { useAuthStore } from '@/stores/auth-store'
import { apiErrorMessage } from '@/lib/api'
import { I18nProvider, getLang, translate } from '@/lib/i18n'
import { DirectionProvider } from './context/direction-provider'
import { FontProvider } from './context/font-provider'
import { ThemeProvider } from './context/theme-provider'
// Generated Routes
import { ApiWakeBanner } from './components/secforge/api-wake-banner'
import { routeTree } from './routeTree.gen'
// Polices auto-hébergées (aucun appel à Google Fonts)
import '@fontsource-variable/inter'
import '@fontsource-variable/manrope'
// Styles
import './styles/index.css'

function onAuthLost() {
  useAuthStore.getState().auth.reset()
  toast.error(translate(getLang(), 'auth.sessionExpired'))
  router.navigate({
    to: '/sign-in',
    search: { redirect: router.history.location.href },
  })
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) =>
        failureCount < 2 &&
        !(
          error instanceof AxiosError &&
          [401, 403, 404, 422].includes(error.response?.status ?? 0)
        ),
      refetchOnWindowFocus: import.meta.env.PROD,
      staleTime: 10 * 1000,
    },
  },
  queryCache: new QueryCache({
    onError: (error) => {
      if (error instanceof AxiosError && error.response?.status === 401)
        onAuthLost()
    },
  }),
  mutationCache: new MutationCache({
    onError: (error) => {
      if (error instanceof AxiosError && error.response?.status === 401)
        return onAuthLost()
      toast.error(apiErrorMessage(error, translate(getLang(), 'error.generic')))
    },
  }),
})

const router = createRouter({
  routeTree,
  context: { queryClient },
  defaultPreload: 'intent',
  defaultPreloadStaleTime: 0,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}

const rootElement = document.getElementById('root')!
if (!rootElement.innerHTML) {
  document.documentElement.lang = getLang()
  ReactDOM.createRoot(rootElement).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <I18nProvider>
          <ThemeProvider>
            <FontProvider>
              <DirectionProvider>
                <ApiWakeBanner />
                <RouterProvider router={router} />
              </DirectionProvider>
            </FontProvider>
          </ThemeProvider>
        </I18nProvider>
      </QueryClientProvider>
    </StrictMode>
  )
}
