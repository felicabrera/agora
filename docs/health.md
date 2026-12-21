# Contrato de health

Cada componente de ÁGORA que corre en producción responde un health con el mismo
formato, para saber en cualquier momento qué versión y qué commit corre cada parte.
Hoy lo cumple el backend (`agora-api`). El frontend lo cumple desde su primer deploy.

## Respuesta

`GET` al health de un componente devuelve `200` con un objeto JSON de exactamente
cuatro campos, todos strings:

```json
{"status":"ok","component":"backend","version":"0.2.0","commit":"6b88feba2370"}
```

| Campo | Valor |
|---|---|
| `status` | `"ok"` si el componente atiende pedidos. |
| `component` | `"backend"` o `"frontend"`. |
| `version` | La versión de release del componente (`MAJOR.MINOR.PATCH`), o `"unknown"` si no se pudo leer. |
| `commit` | Los primeros 12 caracteres del commit compilado, con `-dirty` si el árbol tenía cambios sin commitear, o `"unknown"` si el build no lo recibió. |

Reglas:

- La respuesta lleva `Content-Type: application/json; charset=utf-8`,
  `X-Content-Type-Options: nosniff` y `Cache-Control: no-store`, para que nadie vea
  un commit que ya no corre.
- No se publica la versión de Go, de Node ni de ninguna otra herramienta de build:
  le diría a cualquiera qué vulnerabilidades conocidas tiene el servidor.
- Un campo nuevo se agrega en los dos componentes a la vez y en este documento.

## Rutas

| Componente | Ruta pública | Ruta en el servicio |
|---|---|---|
| backend | `/api/v1/health` | `/v1/health` |
| backend (compatibilidad) | `/api/health` | `/health` |
| frontend | `/health` | `/health` |

nginx manda todo `/api/` al backend sacándole el prefijo `/api`. El backend contesta
`404` con `{"error":"not_found"}` a cualquier ruta o método que no atiende, también a
una ruta no canónica como `//health`, `/v1/../health` o `/health/`, que no se redirige.
Así una ruta mal escrita que llega al backend nunca parece un endpoint que funciona.

Esa garantía vale para la ruta que recibe el backend, y esa ruta depende de la
`location` de nginx por la que entra el pedido:

- `/api/`: su `proxy_pass` lleva URI, así que nginx manda la ruta normalizada (une
  barras repetidas y resuelve `.` y `..`) y sin el prefijo `/api`. Por ejemplo,
  `/api//v1/health` llega como `/v1/health` y devuelve el health.
- `/`: su `proxy_pass` no lleva URI, así que nginx manda la ruta tal como la escribió
  el cliente. Por ejemplo, `/v1//health` llega igual y el backend contesta `404`.

Mientras no haya frontend desplegado, `/` también llega al backend: por eso
`/health` y `/v1/health` sin el prefijo `/api` hoy devuelven el health del backend.
Cuando el frontend tome `/`, `/health` pasa a ser el suyo y el del backend queda solo
bajo `/api/`.
