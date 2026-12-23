# Ceremonia de claves

La ceremonia produce lo que consume el descifrado por umbral: la clave pública de la
elección, una clave de verificación `Y_i` por autoridad y un share secreto por autoridad
(decisión de arquitectura 4). `internal/ceremony` define la interfaz `Ceremony` y su
resultado común; el dealer de Lite es la primera implementación y el DKG de Pedersen de Pro
será la segunda, con la misma salida.

## Custodia de los shares

`Result.Public` es igual para toda implementación y todo participante. `Result.Shares` tiene
solo los shares de los que esa corrida es custodia, cada uno con su índice. El dealer de Lite
custodia los n hasta repartirlos, así que devuelve todos. Un participante del DKG de Pro
custodia solo el suyo y devuelve uno, así que ninguna corrida tiene por sí sola un quórum.
Después de la ceremonia tampoco se juntan shares: cada autoridad usa el suyo en su máquina
para calcular su parcial con la prueba, y quien combina recibe solo los parciales.

## Reparto verificado

`crypto/threshold` publica, junto con los shares, los compromisos de Feldman
`C_k = a_k·G` sobre los coeficientes del polinomio. Un share `x_i` es correcto si y solo si

```
x_i·G = Σ_k i^k · C_k
```

La clave pública es `C_0` y la clave de verificación `Y_i` es el lado derecho, así que los
compromisos bastan para derivar todo lo público. `threshold.VerifyShare` hace la
comprobación; cada autoridad la corre sobre su share sin confiar en la palabra del dealer.

## Dealer (Lite)

```console
$ agorakit ceremony dealer --n 5 --t 3 --out ceremonia/
$ agorakit ceremony verify --share ceremonia/authority-2.json --public ceremonia/public.json
```

`dealer` escribe en `--out`:

- `authority-<i>.json`: el share de la autoridad `i` y los compromisos. **Es secreto** (modo
  0600): cada archivo va a un solo titular y se borra de la máquina del dealer. Cualquier
  `t` de ellos son la clave de descifrado.
- `public.json`: clave pública, compromisos y `Y_i`. No es secreto.

`--out` no tiene que existir, pero su carpeta padre sí: el dealer no crea carpetas, porque una
carpeta nueva solo queda grabada a disco si también se graban las de arriba, y así lo único que
hay que sincronizar es la carpeta padre. Si el camino pasa por un enlace simbólico, el dealer
publica y sincroniza en la carpeta real, y resuelve el camino igual que el sistema operativo:
separa el último nombre tal como se escribió y sigue los enlaces en orden, sin limpiar antes el
texto, porque `enlace/../c` sube desde el destino del enlace y no desde la carpeta que lo
contiene. Al terminar imprime ese camino real, que es donde quedó la ceremonia. El dealer escribe todo en un directorio temporal al lado
(`.ceremony-staging-*`) y lo mueve a `--out` como último paso, con un renombrado que nunca
reemplaza lo que ya exista. Si algo falla antes, borra el directorio temporal: una corrida que
falla no deja una ceremonia a medias y dos corridas a la vez no mezclan archivos. Si el
proceso muere a mitad de camino no puede limpiar, y el directorio temporal puede tener todos
los shares: la corrida siguiente se niega a repartir hasta que el operador compruebe que no hay
otra corrida activa y lo destruya. Antes de publicar, el dealer sincroniza los archivos y el
directorio, para que un corte de luz no deje `--out` con archivos faltantes. El prefijo
`.ceremony-staging-` queda reservado y `--out` no puede empezar con él, así una ceremonia
publicada nunca se confunde con un directorio temporal. El comando no imprime shares.

El dealer corre solo en Linux y macOS. En Windows, Go no convierte el modo 0600 en permisos
privados, así que los archivos de las autoridades heredarían los permisos de la carpeta, y
juntos son la clave de descifrado. Linux y macOS respetan el modo y tienen el renombrado
atómico sin reemplazo. `verify` comprueba el share
contra los compromisos del mismo archivo; con `--public` comprueba además que sean los
publicados, que es lo que detecta a un dealer que le dio a una autoridad un polinomio
distinto al de las demás.

## Límites

- El dealer conoce el secreto mientras corre. Después de repartir descarta el polinomio,
  pero en Go eso libera los valores para el recolector de basura, no sobrescribe su
  memoria. Por eso Lite lo acepta y Pro lo reemplaza por un DKG.
- Llevar cada archivo a su titular por un canal de confianza es tarea del operador.
- Los archivos están versionados (`agora-ceremony-authority/v1`, `agora-ceremony-public/v1`)
  y el grupo es ristretto255.
