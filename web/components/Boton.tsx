import type { ButtonHTMLAttributes, ReactNode } from 'react'
import styles from './Boton.module.css'

export type VarianteBoton = 'principal' | 'secundario' | 'texto' | 'peligro'
export type TamanoBoton = 'escritorio' | 'celular' | 'grande'

export interface BotonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variante?: VarianteBoton
  tamano?: TamanoBoton
  children: ReactNode
}

/** Botón nativo accesible. "peligro" NO ejecuta acciones destructivas sin confirmación externa. */
export function Boton({
  variante = 'principal',
  tamano = 'celular',
  children,
  className = '',
  type = 'button',
  ...props
}: BotonProps) {
  return (
    <button
      type={type}
      className={`${styles.boton} ${styles[variante]} ${styles[tamano]} ${className}`.trim()}
      {...props}
    >
      {children}
    </button>
  )
}
