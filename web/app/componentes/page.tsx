import { Boton, type TamanoBoton } from '@/components/Boton'
import { CampoTexto, type TamanoCampo } from '@/components/CampoTexto'
import { Aviso } from '@/components/Aviso'
import { PasoProgreso } from '@/components/PasoProgreso'

const tamanos: { id: TamanoBoton; etiqueta: string }[] = [
  { id: 'escritorio', etiqueta: '40 px · escritorio' },
  { id: 'celular', etiqueta: '48 px · celular' },
  { id: 'grande', etiqueta: '56 px · celular grande' },
]
const recorrido = ['Ingreso', 'Papeleta', 'Confirmación', 'Comprobante']

function Muestrario() {
  return (
    <div className="muestras">
      <section aria-label="Botones">
        <h3>Botón</h3>
        {tamanos.map(({ id, etiqueta }) => (
          <div key={id}>
            <p className="etiqueta">{etiqueta}</p>
            <div className="fila-botones">
              <Boton tamano={id} variante="principal">Continuar</Boton>
              <Boton tamano={id} variante="secundario">Volver</Boton>
              <Boton tamano={id} variante="texto">Ver detalles</Boton>
              <Boton tamano={id} variante="peligro">Cerrar elección</Boton>
            </div>
          </div>
        ))}
      </section>
      <section aria-label="Campos de texto">
        <h3>Campo de texto</h3>
        {tamanos.map(({ id, etiqueta }) => (
          <div key={id}>
            <p className="etiqueta">{etiqueta}</p>
            <CampoTexto tamano={id as TamanoCampo} etiqueta="Número de cédula"
              ayuda="Ingresá el número sin puntos ni guiones." placeholder="12345678" />
          </div>
        ))}
        <CampoTexto etiqueta="Número de cédula con error" defaultValue="123"
          ayuda="Ingresá el número sin puntos ni guiones."
          error="Revisá el formato del número ingresado." />
      </section>
      <section aria-label="Avisos de estado">
        <h3>Aviso</h3>
        <div className="muestras-avisos">
          <Aviso tipo="informacion" titulo="Información">La elección estará disponible en el plazo indicado.</Aviso>
          <Aviso tipo="exito" titulo="Correcto">La información se guardó.</Aviso>
          <Aviso tipo="advertencia" titulo="Atención">Revisá los datos antes de continuar.</Aviso>
          <Aviso tipo="error" titulo="Hay un problema">Revisá el dato marcado e intentá de nuevo.</Aviso>
        </div>
      </section>
      <section aria-label="Indicador de progreso">
        <h3>Paso de progreso</h3>
        <PasoProgreso pasos={recorrido} actual={2} />
      </section>
    </div>
  )
}

export default function Componentes() {
  return (
    <section>
      <h1>Componentes</h1>
      <p className="introduccion">
        Botón, campo de texto, aviso y paso de progreso según la guía de producto v1.1.
        Muestras con datos de ejemplo en claro y oscuro.
      </p>
      <div className="vista-doble">
        <section className="panel-tema preview-claro" aria-label="Componentes en tema claro" data-tema="claro">
          <h2>Claro</h2><Muestrario />
        </section>
        <section className="panel-tema preview-oscuro" aria-label="Componentes en tema oscuro" data-tema="oscuro">
          <h2>Oscuro</h2><Muestrario />
        </section>
      </div>
      <p className="introduccion">
        Muestras sin acciones destructivas. En producción, el botón de peligro requiere confirmación de dos integrantes, según la guía.
      </p>
    </section>
  )
}
