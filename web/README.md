# ágora/web

Base del cliente web de ágora con Next.js y TypeScript. Incluye los tokens de producto v1.1, la fuente Geist, selector de tema y el componente Botón con variantes principal, secundario, texto y peligro.

## Desarrollo local

Requisito: Node.js 22 y npm.

```bash
cd web
npm ci
npm run dev
```

Abrir http://localhost:3000/componentes.

## Verificaciones

```bash
npm run lint
npm run build
npm run typecheck
npm audit --audit-level=high --omit=dev
```

La ruta `/componentes` es un catálogo para comprobar componentes y temas, no una pantalla definitiva de votación.
