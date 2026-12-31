'use client'

import { useSyncExternalStore } from 'react'

type Tema = 'claro' | 'oscuro' | 'sistema'
const TEMAS: Tema[] = ['claro', 'oscuro', 'sistema']
const EVENTO_TEMA = 'agora:cambio-tema'

function obtenerTema(): Tema {
  const actual = document.documentElement.dataset.tema
  return actual === 'claro' || actual === 'oscuro' ? actual : 'sistema'
}

function suscribir(notificar: () => void) {
  window.addEventListener(EVENTO_TEMA, notificar)
  return () => window.removeEventListener(EVENTO_TEMA, notificar)
}

export function SelectorTema() {
  // La instantánea del servidor coincide con el primer render del cliente.
  const tema = useSyncExternalStore(suscribir, obtenerTema, () => 'sistema')

  function cambiarTema(nuevo: Tema) {
    document.documentElement.dataset.tema = nuevo
    try {
      localStorage.setItem('agora-tema', nuevo)
    } catch {
      // El almacenamiento es opcional.
    }
    window.dispatchEvent(new Event(EVENTO_TEMA))
  }

  return (
    <div className="control-tema">
      <label htmlFor="selector-tema">Tema</label>
      <select id="selector-tema" value={tema} onChange={(e) => cambiarTema(e.target.value as Tema)}>
        {TEMAS.map((t) => (
          <option key={t} value={t}>{t.charAt(0).toUpperCase() + t.slice(1)}</option>
        ))}
      </select>
    </div>
  )
}
