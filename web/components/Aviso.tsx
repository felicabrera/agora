import type { ReactNode } from 'react'
import styles from './Aviso.module.css'

export type TipoAviso = 'informacion' | 'exito' | 'advertencia' | 'error'
export interface AvisoProps {
  tipo: TipoAviso
  titulo: string
  children: ReactNode
  className?: string
}

/** Símbolos SVG con el trazo de 2 px y la retícula 24 de la guía. */
function IconoEstado({ tipo }: { tipo: TipoAviso }) {
  return (
    <svg aria-hidden="true" focusable="false" className={styles.icono}
      viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
      strokeLinecap="butt" strokeLinejoin="miter">
      {tipo === 'informacion' && <><circle cx="12" cy="12" r="9" /><path d="M12 10.5V17M12 7V9" /></>}
      {tipo === 'exito' && <><circle cx="12" cy="12" r="9" /><path d="M7.8 12.2L10.6 15L16.2 9.4" /></>}
      {tipo === 'advertencia' && <><path d="M12 3L22 21H2Z" /><path d="M12 9V15M12 17V19" /></>}
      {tipo === 'error' && <><circle cx="12" cy="12" r="9" /><path d="M8.8 8.8L15.2 15.2M15.2 8.8L8.8 15.2" /></>}
    </svg>
  )
}

export function Aviso({ tipo, titulo, children, className = '' }: AvisoProps) {
  return (
    <div className={`${styles.aviso} ${styles[tipo]} ${className}`.trim()}
      role={tipo === 'error' || tipo === 'advertencia' ? 'alert' : 'status'}>
      <span className={styles.simbolo}><IconoEstado tipo={tipo} /></span>
      <div className={styles.contenido}>
        <strong className={styles.titulo}>{titulo}</strong>
        <div className={styles.descripcion}>{children}</div>
      </div>
    </div>
  )
}
