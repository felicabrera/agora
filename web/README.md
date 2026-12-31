# ágora/web

Base de la aplicación web de ágora con Next.js y TypeScript. Incluye los tokens de diseño de producto v1.1, tipografía Geist, selección de tema y el componente Botón.

## Desarrollo local

Requisitos: Node.js 22 y npm.

```bash
cd web
npm ci
npm run dev
```

Abrir `http://localhost:3000/componentes`.

Las fuentes Geist se incluyen en `web/public/fuentes/`, junto con la licencia OFL. No hace falta copiarlas.

## Verificaciones

```bash
npm run lint
npm run typecheck
npm run build
npm audit
```

El flujo `.github/workflows/nextjs-ci.yml` ejecuta las verificaciones de Next.js en las solicitudes a `development`.

## Publicación

La aplicación se configura con `output: 'export'` en `next.config.ts`. El comando `npm run build` genera archivos estáticos en `web/out/`, que deben publicarse con un servidor de archivos estáticos. No se utiliza `next start`.

La ruta `/componentes` es un catálogo con ejemplos demostrativos, no una pantalla definitiva de votación.
