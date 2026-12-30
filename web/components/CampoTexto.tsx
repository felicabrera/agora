import { useId, type InputHTMLAttributes } from 'react'
import styles from './CampoTexto.module.css'

export type TamanoCampo = 'escritorio' | 'celular' | 'grande'

export interface CampoTextoProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'size'> {
  etiqueta: string
  ayuda?: string
  error?: string
  tamano?: TamanoCampo
}

/** Campo nativo con etiqueta y mensajes asociados para lectores de pantalla. */
export function CampoTexto({
  etiqueta, ayuda, error, tamano = 'escritorio', id,
  'aria-describedby': descripcionExterna,
  className = '', ...inputProps
}: CampoTextoProps) {
  const generado = useId()
  const campoId = id ?? `campo-${generado}`
  const ayudaId = `${campoId}-ayuda`
  const errorId = `${campoId}-error`
  const descripcion = [descripcionExterna, ayuda && ayudaId, error && errorId]
    .filter(Boolean).join(' ') || undefined

  return (
    <div className={`${styles.campo} ${className}`.trim()}>
      <label className={styles.etiqueta} htmlFor={campoId}>{etiqueta}</label>
      <input
        {...inputProps}
        id={campoId}
        className={`${styles.entrada} ${styles[tamano]} ${error ? styles.invalido : ''}`.trim()}
        aria-describedby={descripcion}
        aria-invalid={error ? true : inputProps['aria-invalid']}
      />
      {ayuda && <p id={ayudaId} className={styles.ayuda}>{ayuda}</p>}
      {error && <p id={errorId} className={styles.error} role="alert">{error}</p>}
    </div>
  )
}
