/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Origine de l'API SecForge si elle est servie à part (ex. https://api.exemple.fr) ; vide = même origine. */
  readonly VITE_API_ORIGIN?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
