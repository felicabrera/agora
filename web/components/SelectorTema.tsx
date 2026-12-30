
'use client'

import { useState } from 'react'

type Tema = 'claro' | 'oscuro' | 'sistema'

const TEMAS: Tema[] = ['claro', 'oscuro', 'sistema']

export function SelectorTema() {
  const [tema, setTema] = useState<Tema>(() => {
    if (typeof document === 'undefined') return 'sistema'

    const actual = document.documentElement.dataset.tema
    return actual === 'claro' || actual === 'oscuro'
      ? actual
      : 'sistema'
  })

  function cambiarTema(nuevo: Tema) {
    setTema(nuevo)
    document.documentElement.dataset.tema = nuevo

    try {
      localStorage.setItem('agora-tema', nuevo)
    } catch {
      // El almacenamiento es opcional.
    }
  }

  return (
    <div className="control-tema">
      <label htmlFor="selector-tema">Tema</label>

      <select
        id="selector-tema"
        value={tema}
        onChange={(e) => cambiarTema(e.target.value as Tema)}
      >
        {TEMAS.map((t) => (
          <option key={t} value={t}>
            {t.charAt(0).toUpperCase() + t.slice(1)}
          </option>
        ))}
      </select>
    </div>
  )
}
