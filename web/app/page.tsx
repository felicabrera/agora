import Link from 'next/link'

export default function Inicio() {
  return (
    <section>
      <h1>ágora</h1>
      <p className="introduccion">
        Base visual inicial del cliente del votante y del panel de la comisión.
        Esta entrega utiliza datos demostrativos y no está conectada al núcleo electoral.
      </p>
      <Link href="/componentes">Ver catálogo de componentes</Link>
    </section>
  )
}
