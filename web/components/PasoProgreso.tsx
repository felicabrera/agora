import styles from './PasoProgreso.module.css'

export interface PasoProgresoProps {
  pasos: readonly string[]
  actual: number // base 1: 1 = primer paso
  className?: string
}

/** Indicador informativo; no actÃºa como navegaciÃ³n ni como botones. */
export function PasoProgreso({ pasos, actual, className = '' }: PasoProgresoProps) {
  if (pasos.length === 0) return null
  const indice = Math.min(Math.max(Math.trunc(actual) || 1, 1), pasos.length)
  return (
    <div className={`${styles.progreso} ${className}`.trim()}
      role="group" aria-label="Progreso de la votaciÃ³n">
      <ol className={styles.lista}>
        {pasos.map((paso, i) => {
          const numero = i + 1
          const estado = numero < indice ? 'completado' : numero === indice ? 'actual' : 'pendiente'
          return (
            <li key={`${numero}-${paso}`} className={`${styles.paso} ${styles[estado]}`}
              aria-current={numero === indice ? 'step' : undefined}
              >
              <span aria-hidden="true">{numero}</span>
              <span className={styles.oculto}>Paso {numero}: {paso}, {estado}</span>
            </li>
          )
        })}
      </ol>
      <p className={styles.leyenda}>Paso {indice} de {pasos.length} Â· {pasos[indice - 1]}</p>
    </div>
  )
}
