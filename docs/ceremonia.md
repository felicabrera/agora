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
custodia solo el suyo y devuelve uno, así que ninguna corrida tiene por sí sola un quórum: el
descifrado junta un share de t resultados distintos.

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

`--out` no tiene que existir. El dealer escribe todo en un directorio temporal al lado y lo
renombra a `--out` como último paso: una corrida que falla no deja shares sueltos ni una
ceremonia a medias, y dos corridas a la vez no mezclan archivos. El comando no imprime
shares. `verify` comprueba el share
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
