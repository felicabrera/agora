import { Boton, type TamanoBoton } from '@/components/Boton'

const tamanos: { id: TamanoBoton; etiqueta: string }[] = [
  { id: 'escritorio', etiqueta: '40 px · escritorio' },
  { id: 'celular', etiqueta: '48 px · celular' },
  { id: 'grande', etiqueta: '56 px · celular grande' },
]
function Muestrario() {
  return <div className="muestras">{tamanos.map(({id, etiqueta}) =>
    <div key={id}><p className="etiqueta">{etiqueta}</p><div className="fila-botones">
      <Boton tamano={id} variante="principal">Continuar</Boton>
      <Boton tamano={id} variante="secundario">Volver</Boton>
      <Boton tamano={id} variante="texto">Ver detalles</Boton>
      <Boton tamano={id} variante="peligro">Cerrar elección</Boton>
    </div></div>
  )}</div>
}
export default function Componentes() {
  return <section>
    <h1>Componentes · Botón</h1>
    <p className="introduccion">Cuatro variantes y tres alturas según la guía de producto v1.1. Probá navegar con Tab: el foco se indica con un contorno naranja de 3 px, separado 3 px.</p>
    <div className="vista-doble">
      <section className="panel-tema preview-claro" aria-label="Muestra de botones en tema claro" data-tema="claro">
        <h2>Claro</h2><Muestrario />
      </section>
      <section className="panel-tema preview-oscuro" aria-label="Muestra de botones en tema oscuro" data-tema="oscuro">
        <h2>Oscuro</h2><Muestrario />
      </section>
    </div>
    <p className="introduccion">Muestras sin acciones destructivas. En producción, el botón de peligro requiere confirmación por dos integrantes, según la guía.</p>
  </section>
}
