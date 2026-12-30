import type { Metadata } from 'next'
import type { ReactNode } from 'react'
import Image from 'next/image'
import Link from 'next/link'
import { SelectorTema } from '@/components/SelectorTema'
import './tokens-v1.1.css'
import './globals.css'

export const metadata: Metadata = {
  title: 'ÁGORA — Componentes',
  description: 'Base visual de ÁGORA con tokens v1.1.',
}

// Recupera la elección antes de pintar para evitar parpadeo; no hace llamadas externas.
const temaInicial = `(function(){try{var t=localStorage.getItem('agora-tema');document.documentElement.dataset.tema=(t==='claro'||t==='oscuro')?t:'sistema';}catch(e){document.documentElement.dataset.tema='sistema';}})();`

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="es" data-tema="sistema" suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: temaInicial }} /></head>
      <body>
        <div className="pagina">
          <header className="cabecera">
            <Link className="marca" href="/" aria-label="ÁGORA, inicio">
              <Image className="logo-claro" src="/logos/agora-logo-negro-acento.svg" alt="ÁGORA" width={160} height={65} unoptimized />
              <Image className="logo-oscuro" src="/logos/agora-logo-blanco-acento.svg" alt="ÁGORA" width={160} height={65} unoptimized />
            </Link>
            <SelectorTema />
          </header>
          <main id="contenido">{children}</main>
          <footer className="pie">ÁGORA · Proyecto Final de Grado · Biblioteca de componentes v1.1</footer>
        </div>
      </body>
    </html>
  )
}
