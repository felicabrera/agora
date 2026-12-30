# ÁGORA

**Auditable Government Open Registry Architecture** — the cryptographic core of an
auditable electronic voting system: homomorphic ElGamal, zero-knowledge ballot-validity
proofs and threshold decryption, in Go.

> **English (short version).** ÁGORA is the voting system itself: it encrypts a ballot,
> proves the ballot is valid without revealing it, aggregates ballots homomorphically and
> decrypts only the final total, under a threshold of authorities. Its companion
> [FARO](https://github.com/felicabrera/faro) is the public append-only log that makes the
> result independently auditable, and [ÁBACO](https://github.com/felicabrera/abaco)
> measures what the cryptography costs. This repository currently contains the
> cryptographic core and the service skeletons; the protocol layer is under development.
> Documentation below is in Spanish, the language of its primary audience.

---

## Estado actual

En desarrollo. El repositorio contiene:

| Componente | Qué hace |
|---|---|
| `crypto/group` | Grupo de orden primo (ristretto255, RFC 9496) detrás de una interfaz |
| `crypto/elgamal` | ElGamal exponencial (aditivamente homomórfico) |
| `crypto/zkp` | OR-proof `{0,1}` (CDS) + prueba 1-de-C (Chaum-Pedersen), Fiat-Shamir |
| `crypto/threshold` | Shamir con compromisos de Feldman + descifrado por umbral verificado |
| `crypto/ballot` | Papeleta cifrada y su serialización canónica |
| `internal/election` | Manifiesto canónico, `election_id` y regla de publicación del resultado |
| `internal/ceremony` | Ceremonia de claves con dealer y reparto verificado |
| `internal/cedula` | Autenticación con la cédula: desafío, firma, cadena, revocación y límites ([docs/cedula.md](docs/cedula.md)) |
| `cmd/agora-api` | Servidor: configuración, logging, `/v1/health`, desafío de la cédula, apagado ordenado |
| `cmd/agorakit` | CLI de operador: `version`, `keygen`, `ceremony` |

## Relación con ÁBACO

El núcleo criptográfico de `crypto/` proviene de
[ÁBACO](https://github.com/felicabrera/abaco), donde se escribió y se midió primero. Vive
aquí, público para lectura y auditoría, para que un tercero pueda verificar un escrutinio
sin ejecutar el servidor de ÁGORA y exista una sola implementación de ElGamal en la
plataforma.

El código es público para consulta y verificación, no para reutilización: no está
licenciado para que terceros lo importen o distribuyan.

## Quickstart

Requiere **Go 1.26+**.

```console
$ git clone https://github.com/felicabrera/agora && cd agora
$ make build

# Genera una clave de elección con umbral 3 de 5:
$ ./bin/agorakit keygen --authorities 5 --threshold 3

# Levanta el esqueleto de la API:
$ ./bin/agora-api
$ curl localhost:8080/v1/health
{"status":"ok","component":"backend","version":"0.2.0","commit":"6b88feba2370"}
```

`make help` lista el resto de los targets.

## Especificación criptográfica

Criptografía estándar y documentada; no se inventan variantes. Las referencias están
citadas en los comentarios de cada paquete.

**Grupo.** [ristretto255](https://ristretto.group/) (RFC 9496) sobre Curve25519: grupo de
orden primo, sin cofactor ni subgrupos pequeños, que es lo que ElGamal y Schnorr asumen.
Está detrás de una interfaz (`crypto/group`) para permitir un segundo backend.

**ElGamal exponencial.** Clave privada `x`, pública `Y = xG`. Cifrado de `m` con
aleatoriedad fresca `r`: `A = rG`, `B = rY + mG`. Homomórfico: `(A₁+A₂, B₁+B₂)` cifra
`m₁+m₂`. La frescura de `r` da seguridad semántica (IND-CPA), que es lo que permite que
FARO sea público. *(ElGamal 1985; Cramer-Gennaro-Schoenmakers, EUROCRYPT '97.)*

**ZKP de validez `{0,1}`.** Prueba disyuntiva de que un ciphertext cifra 0 **o** 1 sin
revelar cuál: composición OR estilo CDS de dos sigma-protocolos Chaum-Pedersen, no
interactiva por Fiat-Shamir. El hash incluye un separador de dominio, la clave pública y
el ciphertext completo; omitirlos rompe la solidez. *(Cramer-Damgård-Schoenmakers,
CRYPTO '94; Chaum-Pedersen, CRYPTO '92; Fiat-Shamir, CRYPTO '86.)*

**Prueba 1-de-C.** La OR-proof por casilla garantiza `{0,1}` en cada una; para que la
papeleta sea un voto real hace falta probar que cifra **exactamente un 1**. Se agrega una
prueba Chaum-Pedersen sobre el ciphertext agregado. Una papeleta que vota a dos candidatos
es rechazada.

**Descifrado por umbral.** Polinomio de grado `t−1` sobre `Z_q` con `x = f(0)`; shares
`(i, f(i))`. Cada autoridad publica `Dᵢ = xᵢ·A`; la interpolación de Lagrange en 0 recupera
`x·A`. Con `t−1` shares no se puede. *(Shamir, CACM 1979.)*

## Límites conocidos

Declararlos protege la honestidad del proyecto:

- **La implementación criptográfica es de referencia, no de producción.** No fue auditada
  por terceros ni endurecida contra ataques de canal lateral (timing, caché).
- **El reparto de shares usa un dealer confiable.** El generador conoce `x` durante la
  ceremonia. La variante sin dealer (Pedersen, EUROCRYPT '91) es la mejora prevista.
- **La capa de protocolo está en desarrollo.** El padrón, los tokens, la API de emisión y
  el escrutinio todavía no están disponibles.

## Estructura del repositorio

```
crypto/group/        # interfaz del grupo + backend ristretto255
crypto/elgamal/      # ElGamal exponencial
crypto/zkp/          # OR-proof {0,1} + prueba 1-de-C
crypto/threshold/    # Shamir + descifrado por umbral
crypto/ballot/       # papeleta cifrada con sus pruebas y serialización canónica
cmd/agora-api/       # servidor de la API de elección
cmd/agorakit/        # CLI de operador
internal/config/     # configuración por entorno
internal/election/   # manifiesto canónico, election_id y regla de publicación del resultado
internal/ceremony/   # ceremonia de claves
internal/cedula/     # autenticación con la cédula
internal/version/    # información de build estampada por el toolchain
```

## Tests

```console
$ make test-race     # corrección criptográfica, con race detector
$ make lint          # golangci-lint v2
```

## Cómo contribuir

- **Ramas desde `development`**, con un PR de vuelta a `development`. `main` solo recibe
  lo que ya pasó por `development`.
- **Conventional Commits en español**, en los commits y en el título del PR:
  `tipo(scope): descripción`, por ejemplo `feat(crypto/ballot): …` o `ci: …`.
- **El PR usa la plantilla** ([`.github/pull_request_template.md`](.github/pull_request_template.md)).
  Si toca `crypto/`, se responde el ítem de portabilidad y E/S, y en todos los casos se
  revisa contra las decisiones de [`docs/architecture.md`](docs/architecture.md).
- **Review de otro integrante.** El equipo pide una aprobación de otro integrante antes
  de mergear. GitHub solicita revisiones según el [`CODEOWNERS`](.github/CODEOWNERS) de la
  rama base. Resolvé los hilos de revisión y consultá el mínimo vigente de aprobaciones
  en la [regla `protect-def-branches`](https://github.com/felicabrera/agora/rules/18941164).
- **CI en verde** antes de mergear. Se mergea solo con squash, y el historial de la rama
  queda lineal.

## Versiones

Versionado semántico. La versión vive en `internal/version/VERSION` y sube en cada
promoción de `development` a `main`, junto con su entrada en
[`CHANGELOG.md`](CHANGELOG.md). Cuando la promoción entra a `main`, el workflow `Release`
crea el tag `vX.Y.Z` sobre ese commit y el Release en GitHub con la sección de esa versión
del CHANGELOG; si la versión no tiene sección, falla en vez de publicar un Release vacío.
Los Releases empiezan en `v0.2.0`; `v0.1.0` figura solo en el CHANGELOG. `development` no
publica releases. `/health` devuelve la versión y el commit que corre, con el formato de
[docs/health.md](docs/health.md). Mientras la versión sea 0.x, una funcionalidad nueva
sube el número del medio y un arreglo, el último; la 1.0.0 es la v1.0 Lite.

### Promociones a `main`

Cada promoción por squash deja en `main` un commit nuevo. Para que el siguiente PR de
promoción muestre solo el diff pendiente, revisá primero las diferencias entre `main`
y `development`. Incorporá por PR a `development` las correcciones y entradas de releases
anteriores que deban conservarse si solo están en `main`. Prepará también la nueva versión
en `internal/version/VERSION` y `CITATION.cff`, junto con su entrada en `CHANGELOG.md`,
mediante un PR a `development`. Cuando esos cambios estén integrados, creá la rama
temporal de promoción desde `development`.

Ejecutá este bloque en Bash con el árbol de trabajo limpio. Si falla algún comando,
el bloque se detiene.

```bash
(
  set -e
  export LC_ALL=C

  git fetch origin \
    refs/heads/development:refs/remotes/origin/development \
    refs/heads/main:refs/remotes/origin/main
  version=$(git show origin/development:internal/version/VERSION)
  version="${version#"${version%%[![:space:]]*}"}"
  version="${version%"${version##*[![:space:]]}"}"
  git switch -c "chore/promote-v${version}" origin/development
  git diff origin/main HEAD
  git merge --no-ff --no-edit -s ours origin/main
)
```

Si falla `git merge` después de crear la rama temporal, usá `git status` para confirmar
que estás en esa rama y ver si hay un merge en curso. Si lo hay, ejecutá `git merge --abort`
antes de continuar. Corregí la causa del fallo y, con el árbol de trabajo limpio, salí de
la rama temporal y borrala con `git branch -d`. Este ejemplo usa la versión `0.5.0`.

```bash
git switch --detach origin/development &&
  git branch -d chore/promote-v0.5.0
```

Usá el nombre de la rama temporal que acabás de crear. Si Git rechaza el borrado,
revisá los commits de la rama antes de continuar. Cuando se borre la rama, volvé a
ejecutar el bloque de promoción.

El merge local registra el `main` actual como ancestro de la rama temporal y conserva
el contenido de `development`. Una vez que el bloque termine correctamente, usá
`git diff origin/main...HEAD` para comprobar la versión esperada y verificar que se
conserve el historial del changelog. Publicá la rama con `git push -u origin HEAD`
y abrí el PR de esa rama hacia `main` para integrarlo por squash. El merge local
de `main` en la rama de promoción se usó en el
[PR #77](https://github.com/felicabrera/agora/pull/77).

## Seguridad

Ver [`SECURITY.md`](SECURITY.md). Para reportar una vulnerabilidad, usar el canal de
divulgación coordinada descrito allí y no un issue público.

## Licencia

Source-available, solo auditoría, uso no comercial — ver [`LICENSE`](LICENSE). La decisión
es deliberada: un sistema de votación cuyo argumento central es la auditabilidad debe
publicar el código que se está ejecutando, pero eso no implica ceder derechos de
reutilización, modificación o explotación comercial a terceros.

## Referencias

ElGamal (1985) · Cramer, Damgård, Schoenmakers, *Proofs of Partial Knowledge*, CRYPTO '94 ·
Cramer, Gennaro, Schoenmakers, *A Secure and Optimally Efficient Multi-Authority Election
Scheme*, EUROCRYPT '97 · Chaum, Pedersen, CRYPTO '92 · Fiat, Shamir, CRYPTO '86 · Shamir,
*How to Share a Secret*, CACM 1979 · Pedersen, EUROCRYPT '91 ·
[RFC 9496 (ristretto255)](https://www.rfc-editor.org/rfc/rfc9496) ·
[RFC 6962 (Certificate Transparency)](https://www.rfc-editor.org/rfc/rfc6962) ·
[C2SP tlog-tiles](https://c2sp.org/tlog-tiles) ·
[Tessera](https://github.com/transparency-dev/tessera)
