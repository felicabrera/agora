# ÁGORA Web — base de producto v1.1

Se parte del código de `agora-development.zip` y de la configuración de `faro-development/web`.

## Ejecutar

Requisitos: Node.js 22, npm.

```bash
cd web
npm ci
npm run dev
```

Abrir http://localhost:3000/componentes. Para usar Geist, copiá los `.woff2` de `PFG/08_Identidad_Visual/10_Diseño_de_producto/html-de-referencia-v1.1.zip` → `html-de-referencia/assets/fuentes/` a `web/public/fuentes/` **en tu copia local**. Las fuentes no se incluyen en este paquete de entrega. Si no se copian, se usa la tipografía de respaldo del navegador.

## Verificaciones

```bash
npm run lint
npm run build
npm run typecheck
```

El workflow `.github/workflows/nextjs-ci.yml` ejecuta lo anterior en un PR a `development`.

## Notas

- `app/tokens-v1.1.css` es **copia exacta** del Drive. `globals.css` agrega asignaciones de tema explícito sobre los mismos roles.
- Se ofrecen cuatro botones con tres tamaños; `/componentes` contiene comparativas de tema claro y oscuro.
- No se implementó funcionalidad de voto ni endpoints; los botones de la vitrina son demostrativos.
- Falta validación manual de contraste y WCAG 2.2 AA con navegador (zoom, teclado, lector de pantalla).
- El PR requiere revisión de otro integrante y merge en `development`; el ZIP no realiza esas acciones.
