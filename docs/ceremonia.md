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
carpeta nueva solo queda grabada a disco si también se graban las de arriba. El dealer abre la
carpeta padre una sola vez, y es el sistema operativo el que resuelve el camino, con sus propias
reglas para los enlaces simbólicos (incluidos los enlaces protegidos de Linux) y para `..`: así
`enlace/../c` sube desde el destino del enlace, como en cualquier otro comando. Desde ese momento
todo pasa dentro de esa carpeta abierta: la comprobación de que `--out` no exista y de que no
haya restos de otra corrida, el directorio temporal, la publicación y la sincronización. Si
alguien cambia un enlace del camino mientras el dealer corre, la ceremonia igual queda en la
carpeta que se comprobó. Al final, el dealer comprueba que el nombre publicado sea el directorio
que llenó y que `--out`, tal como se escribió, lleve a él; si otro proceso cambió la carpeta o un
enlace del camino, termina con error y da el camino real de la carpeta donde quedó, en vez de
mostrar un camino que lleva a otro lado. Antes de escribir el primer share comprueba que el directorio
temporal sea de su usuario, sin permisos para nadie más y vacío, porque otro usuario con permiso
de escritura en la carpeta padre podría haber puesto uno propio con ese nombre. Antes de renombrar
comprueba además que el directorio temporal siga siendo el que llenó, y si no, no publica nada.
Si no puede comprobar el resultado después del renombrado, conserva la ceremonia y avisa que hay
que revisarla a mano, en vez de borrarla. Si un archivo falla a medio escribir, el dealer lo borra junto con el directorio
temporal.

El dealer escribe todo en un directorio temporal dentro de esa carpeta
(`.ceremony-staging-*`) y lo mueve a `--out` como último paso, con un renombrado que nunca
reemplaza lo que ya exista. Si algo falla antes, borra el directorio temporal: una corrida que
falla no deja una ceremonia a medias y dos corridas a la vez no mezclan archivos. Si el
proceso muere a mitad de camino no puede limpiar, y el directorio temporal puede tener todos
los shares: la corrida siguiente se niega a repartir hasta que el operador compruebe que no hay
otra corrida activa y lo destruya. El prefijo `.ceremony-staging-` queda reservado y `--out` no
puede empezar con él, así una ceremonia publicada nunca se confunde con un directorio temporal.
El comando no imprime shares.

Antes de publicar, el dealer graba a disco los archivos y el directorio temporal, y después del
renombrado graba la carpeta padre. Eso garantiza que, si el dealer terminó bien, un corte de luz
no deja `--out` incompleto ni lo hace desaparecer, siempre que la carpeta padre ya estuviera
grabada a disco antes de empezar. Si el operador acaba de crear la carpeta padre (o alguna de las
de arriba), tiene que grabarla antes de correr el dealer, por ejemplo con `sync`; el dealer no
puede hacerlo por él sin sincronizar carpetas que no son suyas.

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
- La carpeta padre de `--out` tiene que ser del operador y solo él puede escribir en ella
  (sin permiso de escritura para el grupo ni para otros); si no, el dealer no reparte. Así
  ningún otro usuario puede cambiar las entradas de esa carpeta mientras el dealer corre.
  En macOS, además, la carpeta no puede tener entradas de ACL que den permisos a otros
  usuarios; se ven con `ls -leLd carpeta`, que sigue los enlaces simbólicos igual que el dealer. El dealer no las lee porque macOS solo las expone
  por una API de C, y sumar cgo al binario de la ceremonia complica compilarlo y auditarlo
  más de lo que aporta: una ACL así solo la pone el dueño de la carpeta o un administrador.
  Revisarlo es parte de preparar la máquina de la ceremonia.
  Un proceso del mismo usuario queda fuera de lo que el dealer puede defender: puede leer los
  shares igual, así que las comprobaciones de identidad del directorio temporal sirven para
  detectar errores y cambios accidentales, no para frenarlo. La máquina del dealer tiene que
  estar dedicada a la ceremonia mientras corre.
- Los archivos están versionados (`agora-ceremony-authority/v1`, `agora-ceremony-public/v1`)
  y el grupo es ristretto255.
