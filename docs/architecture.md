# Arquitectura de ÁGORA

Este documento describe cómo está organizado el repositorio y por qué, para que las
próximas piezas se agreguen en el lugar correcto. No describe el protocolo completo: eso
está en el documento de tesis.

Registra además el alcance del proyecto (planes Lite, Pro y Urna) y las nueve decisiones
de arquitectura de la hoja de ruta. La aprobación de este documento por el equipo en
`development` es la aprobación conjunta de la fase 0: a partir de ahí, un cambio de alcance
o de una de esas decisiones se hace modificando este archivo en un PR con review.

## Planes y alcance

ÁGORA se ofrece en tres planes que comparten **una sola plataforma** (`agora` + `faro`).
Los tres forman parte del proyecto de grado. No son tres productos: son tres
combinaciones de las mismas piezas, y cada pieza se diseña desde el principio para que
los tres planes se enchufen sin rehacerla.

| Plan | Qué es | Qué suma | Release |
|---|---|---|---|
| **Lite** | Elección remota desde el dispositivo del votante | Tokens de un solo uso, ceremonia de claves con dealer (n=5, t=3), FARO Público o Restringido | v1.0 (21/03/2027) |
| **Pro** | Lite para instituciones | Credenciales institucionales, modo Diferido de FARO, generación de claves sin dealer (DKG de Pedersen) | v1.1 (02/05/2027) |
| **Urna** | Votación presencial | Urna como cliente *plug and play* de los servidores: se registra, descarga la elección, vota sin red durante la jornada y al cierre entrega su lote firmado | v1.2 (13/06/2027) |

Lite se construye primero; Pro y Urna son segundas implementaciones de interfaces que ya
existen en Lite, no ramas aparte del código.

La urna (Go + Fyne en modo quiosco) se desarrolla y se prueba en cualquier Linux o
máquina virtual, con TPM simulado (swtpm) y periféricos simulados. La puesta en marcha
del hardware real (mini PC, imagen base endurecida, UKI, dm-verity, LUKS2 con TPM y PIN,
RAUC) queda fuera de los sprints de desarrollo y se hace cuando el sistema esté completo.

## Los repositorios

| Repositorio | Rol | Lenguaje |
|---|---|---|
| **ÁGORA** (este) | El sistema de votación: cifra, prueba, agrega y descifra. Incluye la API, la CLI de operador, la aplicación de la urna y la web | Go + web |
| **[FARO](https://github.com/felicabrera/faro)** | Log público append-only sobre Tessera, `faro-verify` y explorador | Go + Next.js |

ÁBACO, el benchmark del costo criptográfico, quedó fuera del alcance del proyecto el
25/11/2026. Ningún repositorio de la plataforma depende de él.

La dirección de las dependencias es deliberada y no debe invertirse:

```
ÁGORA  ──cliente de──>  FARO   (HTTP, verificando todo lo que lee)
FARO   ──no conoce──>  ÁGORA
```

FARO no sabe nada de papeletas: almacena bytes opacos y prueba que no los alteró. Que esos
bytes sean una papeleta válida es una conclusión de ÁGORA. Mantener esa frontera es lo que
permite que FARO sea auditado por separado.

## Decisiones de arquitectura

Las nueve decisiones que hacen que Lite, Pro y Urna sean una sola plataforma. Están
aprobadas en la fase 0 y valen desde la fase 1.

### 1. Una sola papeleta

`crypto/ballot` y `crypto/tally` son Go puro, sin E/S y deterministas. El mismo paquete
corre en el servidor, en el navegador (WebAssembly) y en la urna (binario Go). La
criptografía **nunca** se reimplementa en otro lenguaje: si el cliente web necesita
cifrar, carga `crypto/` compilado a WebAssembly.

Consecuencia: la serialización canónica de la papeleta es una sola, y es la entrada del
log. Dos implementaciones no pueden discrepar sobre qué se votó porque no hay dos
implementaciones.

### 2. Canal de emisión como interfaz

El voto entra por dos canales: **remoto** (token + HTTP, Lite y Pro) y **lote de urna**
(Urna). Los dos terminan en el mismo camino de aceptación:

```
canal remoto  ─┐
               ├──>  aceptación atómica  ──>  outbox  ──>  FARO
lote de urna  ─┘
```

La API tiene desde el principio un punto de ingreso de lotes que verifica la firma del
lote, la cadena de hashes del diario, que los dos diarios de la urna coincidan y que las
bancas consumidas en el lote pertenezcan a la mesa de esa urna (decisión 3). También
verifica que cada voto del lote pertenezca a una sesión declarada en el manifiesto para
esa mesa (canal, mesa, inicio y fin de sesión, decisión 6), con esta regla del reloj de la
urna:

- Un voto está en sesión por su lugar en el diario y no por su hora. Vale si está entre el
  registro de apertura y el de cierre de una sesión declarada, dentro de la cadena de
  hashes. La hora de cada voto es informativa.
- Si la urna se reemplaza en el medio de una sesión (decisión 3), el par de apertura y
  cierre abarca toda la cadena de diarios de la mesa: la apertura está en el diario de la
  urna donde empezó la sesión y el cierre en el de la urna que la terminó. El registro de
  cierre por reemplazo cierra el diario de la urna anterior, no la sesión. Los votos de
  ese diario quedan en sesión por el cierre que escribe la urna de reserva, así que la
  ingesta deja en espera el lote de la urna anterior hasta tener el diario de la cadena que
  trae ese cierre. Si al cierre de la elección ningún lote ni copia trae ese cierre, la
  sesión queda sin par y la mesa pasa a la comisión, como en el punto siguiente.
- La hora se controla solo en la apertura y en el cierre. La urna mide la diferencia entre
  su reloj y el del servidor al aprovisionarse y al entregar el lote, y guarda las dos
  mediciones firmadas en el diario, cada una con su incertidumbre (la mitad del tiempo de
  ida y vuelta de la medición, decisión 7). La ingesta corrige la hora de la apertura y
  del cierre con la medición más cercana a esa hora; si falta la de entrega (por ejemplo,
  en la copia del diario que trae una urna de reserva), usa la de la provisión, que está
  firmada en el mismo diario.
- La corrección tiene una cota de error: la incertidumbre de la medición usada más la
  deriva máxima del reloj de la urna (decisión 7) por el tiempo entre esa hora y la
  medición más cercana. La ingesta acepta la hora corregida solo si, sumando y restando la
  cota, queda dentro de la sesión declarada con 5 minutos de tolerancia. La ventana de 14
  días para aprovisionar limita cuánto puede crecer la cota: con la deriva máxima de 200
  ppm son unos 4 minutos si solo está la medición de la provisión, y unos 2 si están las
  dos. Sin la medición de la provisión la urna no abre, así que un diario sin ninguna
  medición no se corrige: la mesa pasa a la comisión.
- Si la hora corregida, con su cota de error, no queda dentro de la tolerancia, o si hay un
  voto fuera de un par de apertura y cierre, la ingesta no rechaza ni acepta el lote: la
  mesa pasa a la comisión electoral con la evidencia (diario, mediciones y actas), igual
  que en la decisión 3. La
  comisión valida la mesa, deja fuera del cómputo las papeletas fuera de sesión (el diario
  las identifica sin revelar su contenido) o la anula, según su reglamento. El cierre no
  termina mientras haya una mesa sin resolver, y la resolución se publica.

El lote de una urna de reserva se acepta con las
reglas de la decisión 3, y si el lote de la urna que reemplazó todavía no llegó, queda en
espera en lugar de rechazarse. La espera termina al cierre de la elección: si el lote
original no llegó, se usa la copia del diario que trae la urna de reserva (decisión 3). En
Lite se ejercita con lotes de prueba generados por software.

### 3. Habilitación del votante como interfaz

Token de un solo uso (Lite), credencial institucional (Pro) y tarjeta con chip verificada
sin red (Urna) implementan la misma interfaz de elegibilidad y consumo único. El resto
del sistema pregunta "¿puede votar?" y "marcar como consumida", sin saber cuál de las
tres hay detrás.

**Identidad digital nacional (prevista, 10/12/2026).** Para clientes de Uruguay se suma
una cuarta implementación: el votante remoto se identifica con ID Uruguay (cédula con
lector o por proximidad, Identidad Digital Abitab o TuID) y la banca se habilita si los
datos que devuelve ID Uruguay (documento y nombre) coinciden con una persona habilitada en
el padrón de esa elección. ID Uruguay solo valida la identidad: sus datos no se guardan. No reemplaza al acceso por
defecto del canal remoto, la verificación con proveedor de la decisión 8. Reglas:

- Los métodos de identificación aceptados y el nivel mínimo se declaran por elección en
  el manifiesto, según el país de la organización. Nunca se eligen por la ubicación del
  votante: alguien que está en otro país vota con los métodos de la elección.
- Declararlos exige campos nuevos y por lo tanto una nueva versión del manifiesto.
- Respuesta de Agesic (tickets 421459 y 421524): da acceso al ambiente de testing, con
  su documentación y cédulas de identidad espécimen para probar la autenticación con
  certificado, pero hoy no está autorizada a dar altas en producción a privados. Por eso
  ID Uruguay queda solo para pruebas y no se ofrece a clientes hasta que exista un camino
  para producción. Para las pruebas se propone OpenID Connect (pendiente de confirmar).
- Quedan abiertos el camino a producción, el nivel mínimo por defecto (intermedio o
  avanzado) y qué métodos de otros países se aceptan; Agesic todavía no respondió esos dos
  últimos puntos.

**Consumo por banca.** Lo que se consume no es el votante sino la banca. Cada banca tiene
en el padrón un titular y uno o más suplentes, y se consume una sola vez, vote el titular
o un suplente. El reemplazo de un titular por un suplente se registra antes de que vote
el suplente y solo si el titular no votó. En el canal remoto lo registra el
administrador; en una mesa de ÁGORA Urna lo registra la mesa durante la jornada, con un
acta firmada por dos integrantes. En ambos casos el reemplazo queda en el registro
auditable de la elección. Una banca ya consumida no se habilita de nuevo para nadie,
aunque llegue el titular.

**Habilitación en la urna.** La urna no habilita bancas después del fin de la sesión. Un
voto habilitado antes del fin puede terminar; si a los 5 minutos del fin no terminó, la
habilitación se cancela y la cancelación queda en el diario. Si la entrada del voto todavía
no está en los dos discos, la banca no se consume. Si ya está y no tiene confirmación, haya
salido o no el papel de control, la mesa indica en la pantalla si hay un papel en la
ventana y la urna escribe esa respuesta con una anulación por plazo que nombra el intento
de impresión abierto, en los dos discos, que libera la banca; después imprime la banda «ANULADO», debajo del papel si estaba o sola, la
deja caer al cajón, y la mesa lo anota en el acta. Un solo
hilo consume la banca y registra el voto en una misma entrada del diario, que se sincroniza
en los dos discos antes de imprimir el papel de control.

El votante revisa el papel de control por la ventana de la impresora y lo confirma o lo
rechaza. Si lo rechaza, la urna escribe una anulación por rechazo de esa entrada en los dos
discos, la banca no se consume, la impresora agrega la banda «ANULADO» debajo del papel, lo
corta y lo deja caer al cajón, y el votante vota de nuevo; la mesa registra el rechazo en
el acta. Después del fin de la sesión, el voto nuevo tiene que
terminar dentro de los mismos 5 minutos de la habilitación. Si lo confirma, la urna registra la confirmación y el
depósito del papel en el diario, entrega el comprobante del votante y recién entonces
habilita al siguiente. La confirmación no
decide el conteo: el voto cuenta desde que su entrada está en los dos discos sin anulación,
y la confirmación sirve para conciliar el diario con los papeles de la urna.

El registro de cierre de la sesión se escribe después de que termina, o se cancela a los 5
minutos, el último voto habilitado antes del fin, así que esos votos quedan dentro del par
de la sesión. El registro guarda dos horas: la del fin de las habilitaciones, que es la que
controla la ingesta (decisión 2), y la de su escritura, que puede ser hasta 5 minutos
posterior.

**Corte de energía en la urna.** Al reiniciar, la urna compara los dos diarios antes de
habilitar a nadie. Un voto cuenta solo si su entrada está en los dos discos y ninguno de
los dos tiene una anulación de esa entrada.

- Si la última entrada de voto está en un solo disco, el papel de control no se imprimió,
  porque se imprime después de sincronizar los dos, y ese voto no cuenta. La urna escribe
  primero una anulación de recuperación en ese mismo disco, encadenado después del voto, y lo
  sincroniza. Recién después copia el voto y la anulación al otro disco, en ese orden, y
  sincroniza.
- Si un disco tiene una anulación que el otro no tiene, la urna copia al otro disco lo
  que le falte, el voto y la anulación en ese orden. Es una recuperación que un corte
  anterior dejó a medias.
- Si un disco tiene un número de intento de impresión o una respuesta de la mesa sobre la
  ventana que el otro no tiene, la urna lo copia al otro disco antes de imprimir nada o
  habilitar a nadie. Esos registros no son votos ni anulaciones, y esa diferencia no
  detiene la emisión.

Con este orden, un segundo corte en cualquier momento de la recuperación deja el voto
anulado: o la anulación todavía no se escribió y el voto sigue en un solo disco, o la
anulación ya está en el disco del voto y la recuperación siguiente la copia. Un voto en
los dos discos sin anulación solo puede venir de un consumo normal. En el voto anulado la
banca no se consume, igual que en una habilitación sin voto registrado, y el votante puede
votar de nuevo; la ingesta deja la papeleta anulada fuera del cómputo. Si la última entrada es una anulación por rechazo o por plazo,
la urna no sabe si la banda «ANULADO» llegó a salir: la imprime de nuevo sobre lo que haya
en la ventana y lo deja caer, y la mesa confirma que la anulación está en el acta antes de
que se habilite a otro. Si la última entrada de voto cuenta y no tiene confirmación, la
urna no sabe si el papel de control llegó a salir. Si ya pasaron 5 minutos del fin de la
sesión, según el reloj corregido, sigue la regla del plazo: escribe una anulación por plazo
que nombra el intento abierto, con la respuesta de la mesa sobre la ventana para ese
intento, imprime la banda y no reimprime. Si no, cada impresión del papel de control
tiene un número de intento, que la urna escribe en los dos discos antes de imprimir; el
primero va en la entrada del voto. La mesa indica en la pantalla si en la ventana hay un
papel completo, uno incompleto o ninguno, y la urna escribe esa respuesta en los dos
discos con el número del intento. Incompleto quiere decir que se ve impresa una parte del
papel de control; una tira en blanco cuenta como ninguno, con la misma regla que se usa en
el recuento. Si el papel está completo, el votante lo confirma o lo
rechaza como siempre y no se reimprime nada, así que no queda en el cajón un papel
anulado con la opción que el votante eligió. Si está incompleto o no hay, la urna
reimprime como sigue. Cada intento tiene una sola respuesta: si ya está
registrada, la urna la reusa en cualquier rama, también en la del plazo, y no la vuelve a
pedir. Primero imprime la banda «ANULADO», que queda debajo del papel incompleto o sale
sola, y la deja caer. Después escribe el intento
siguiente e imprime el papel de control de nuevo, igual al original y sin marca de
reimpresión, y el votante lo confirma o lo rechaza como siempre antes de que se habilite a
otro. Si otro corte interrumpe la recuperación, la urna ya tiene la respuesta de la mesa
para ese intento y no la vuelve a pedir: imprime la banda otra vez, que cae sobre el mismo
papel o sale suelta, y sigue. Así nunca quedan en el cajón dos papeles válidos del mismo
voto, y cada papel marcado queda registrado antes de caer. La mesa anota en el acta cada
reimpresión y lo que respondió sobre la ventana. Si la última entrada de voto tiene
confirmación, la urna no sabe si el comprobante del votante llegó a salir: lo imprime de
nuevo, marcado como reimpresión, antes de habilitar a otro, y si el votante ya no está la
mesa lo guarda con el acta. Si la impresora del comprobante falla en ese momento, la
habilitación sigue igual: la pantalla muestra el código si el votante está, y si ya no
está, la mesa anota en el acta que el comprobante no se entregó y el código no se muestra
a nadie más. Solo el comprobante lleva la marca de reimpresión: si la llevaran los dos
papeles, un votante con dos cortes tendría una marca que también aparece en un único papel
del cajón, y eso ligaría su opción. Cualquier otra diferencia entre los diarios detiene la emisión
y la mesa sigue con el reemplazo o la contingencia de la decisión 3.

**Una banca, un canal.** En una elección mixta el padrón asigna cada banca a un solo
canal: remoto, o una mesa presencial concreta. Titular y suplentes de una banca votan por
el mismo canal. La asignación se fija en el padrón antes de congelar el manifiesto, que
publica una huella por canal y por mesa (decisión 6), así que no cambia durante la
jornada. Cada implementación de la interfaz solo habilita a las bancas de su canal:

- El servidor emite tokens y acepta credenciales solo para bancas asignadas al canal
  remoto. Una banca asignada a una mesa no puede votar remoto.
- La urna recibe en la provisión solo el padrón por banca de sus mesas (una urna de
  reserva lo recibe recién al reemplazar, en el medio de traspaso, decisión 7) y verifica
  la tarjeta contra esa lista sin red. Una banca asignada al canal remoto o a otra mesa
  es rechazada en la urna, antes de votar.
- Al ingresar el lote, el servidor rechaza el lote si registra el consumo de una banca
  que no está asignada a la mesa de esa urna.

**Una urna por mesa.** Cada mesa tiene exactamente una urna asignada en el manifiesto.
Para más capacidad se declaran más mesas, cada una con su parte del padrón. La ingesta
rechaza un lote de una urna que no es la asignada a esa mesa ni una urna de reserva que la
reemplazó según las reglas siguientes. Si la urna falla durante la
jornada, la mesa la cierra y sella su lote, registra en acta firmada por dos integrantes
el cambio a una urna de reserva, y la nueva urna recibe el estado de consumo de bancas de
la anterior antes de habilitar a nadie; nunca hay dos urnas activas a la vez en la misma
mesa.

Las urnas de reserva se declaran en el manifiesto, con sus claves, antes de congelarlo,
como un conjunto de la elección que puede reemplazar a la urna de cualquier mesa; cada
urna de reserva se usa en una sola mesa. Al activarse, la urna de reserva registra en su
propio diario la mesa que atiende y rechaza un segundo reemplazo. Al reemplazar, la urna
de reserva carga desde el medio de traspaso (decisión 7) el diario sellado de la urna
anterior y abre su propio diario con el registro del reemplazo: mesa, número de acta y
hash de cierre del lote anterior. Si el reemplazo ocurre durante una sesión, la urna
anterior escribe en su diario un registro de cierre por reemplazo, que no es un cierre de
sesión; la urna de reserva continúa la misma sesión y el acta de la sesión suma todos los
diarios de la cadena. Si la urna anterior no puede exportar su diario o la reserva no
puede leerlo, no hay forma de saber qué bancas ya se consumieron y no hay reemplazo: la
mesa sigue con el procedimiento de contingencia del reglamento de la organización y los
discos de la urna anterior quedan en custodia. La ingesta acepta el lote de una urna de
reserva solo si está declarada en el manifiesto, no se usó en otra mesa, su diario empieza
con el registro del reemplazo y el hash de cierre coincide con el lote de la urna
anterior; si ese lote todavía no llegó, el de la reserva queda en espera, no se rechaza.
Dos lotes firmados por la misma urna de reserva para mesas distintas indican que su clave
o el equipo están comprometidos: las dos mesas pasan a la comisión electoral; no gana el
lote que llegó primero.

El lote de la urna de reserva incluye la copia del diario sellado de la urna anterior,
firmado con la clave de esa urna. El diario sellado de una urna de reserva incluye las
copias que ella recibió, así que cada reemplazo arrastra la cadena completa de diarios
anteriores de la mesa, cada uno firmado por su urna. La ingesta verifica cada eslabón
contra la clave de su urna en el manifiesto y contra las dos cantidades y el hash de su
acta de reemplazo. El largo de la cadena está acotado por la cantidad de urnas de reserva
declaradas, porque cada una se usa en una sola mesa. El acta del reemplazo, firmada por
dos integrantes de la mesa, registra el hash de cierre y dos cantidades que muestra la
urna de reserva al cargar ese diario: los votos del diario propio de la urna anterior y el
total acumulado de la mesa. Si el lote original llega, debe coincidir con la copia. Si al
cierre de la elección no llegó, la ingesta verifica la copia contra la clave de la urna
anterior en el manifiesto y contra las dos cantidades y el hash del acta, y la usa en su
lugar; ambas quedan publicadas. Si el original y la copia no coinciden, o la copia no
valida, la mesa pasa a la comisión electoral, que resuelve con acta firmada por dos
integrantes según su reglamento. El cierre de la elección no termina mientras haya una
mesa sin resolver. Si el lote original llega después del cierre, se compara con la copia
ya usada: si coincide, se archiva y se publica como evidencia; si no coincide, se registra
como incidente y pasa a la comisión electoral según su reglamento, y el resultado no se
reabre automáticamente.

ÁGORA no mezcla los votos de la contingencia con los de la urna. Si después se recupera el
lote de una urna que dejó a su mesa en contingencia, se ingesta y la comisión electoral
recibe la lista de bancas consumidas en esa urna (quién votó, nunca qué votó) para
compararla con el registro de la contingencia. Una banca que aparece en los dos se
resuelve según el reglamento, como un doble voto en una elección en papel.

Como los conjuntos de bancas de cada canal son disjuntos y cada mesa tiene una sola urna
activa, el consumo único dentro de cada canal alcanza para que ninguna banca vote dos
veces, también mientras la urna está sin red y antes de que llegue su lote. No hay que
reconciliar votos entre canales ni elegir cuál descartar. El cambio de canal de una banca
solo es posible antes de congelar el manifiesto.

### 4. Ceremonia de claves como interfaz

Dealer con reparto verificado (Lite) y DKG de Pedersen sin dealer (Pro) producen la misma
salida: la clave pública de la elección y los shares de los trustees que consume el
descifrado por umbral de `crypto/threshold`. El escrutinio no distingue cómo se generaron.

La interfaz es `Ceremony` en `internal/ceremony`. La parte pública de la salida lleva, además
de la clave pública, los compromisos de Feldman y las claves de verificación `Y_i`, y se
deriva solo de los compromisos (`NewPublic`). Así cada autoridad comprueba su share sin
confiar en quien lo generó, el manifiesto publica las `Y_i` contra las que se verifican los
parciales, y Lite y Pro no pueden derivar las `Y_i` de formas distintas. Los shares quedan
con quien los custodia: el dealer de Lite devuelve los n para repartirlos y cada participante
del DKG de Pro devuelve solo el suyo, para que Pro no junte el secreto en ninguna corrida.
Tampoco se juntan después: cada autoridad calcula su parcial con su share y el escrutinio
recibe solo parciales. La
interfaz se limita a lo que ambas implementaciones comparten: las rondas, el transporte y
las quejas del DKG quedan dentro de su implementación. Detalle en `docs/ceremonia.md`.

### 5. Modos de FARO como configuración

**Público**, **Restringido** y **Diferido** son modos de configuración de un mismo log, no
variantes del código. El modo Diferido también lo usa la urna, que publica después del
cierre.

### 6. Manifiesto con canales y sesiones

El manifiesto de la elección (`internal/election`) declara los canales habilitados
(remoto, presencial), las mesas, la urna asignada a cada mesa y el conjunto de urnas de
reserva de la elección, con sus claves de firma (decisión 3), y los identificadores de los
medios de traspaso (decisión 7). Además declara cuándo y dónde se puede votar:

- **Canal remoto** (web y móvil): un único período continuo de votación, con inicio y
  fin, sin ventanas.
- **Mesas presenciales de ÁGORA Urna**: una o varias sesiones, cada una con inicio y fin.
- **Urna itinerante**: un recorrido, es decir, una lista ordenada de paradas, cada una
  con su lugar y su sesión. Es una función de ÁGORA Urna, no un producto aparte.

El padrón se publica por banca (titular y suplentes, decisión 3), pero el manifiesto es
público, así que no contiene el padrón nominal: por cada canal y mesa publica solo la
huella de su porción del padrón y la cantidad de bancas habilitadas. Así compromete la
asignación de cada banca a un único canal o mesa sin exponerla.

El manifiesto lleva también un **indicador de simulacro**. Una elección marcada como
simulacro usa exactamente el mismo flujo, pero sus resultados nunca se mezclan con los de
una elección real.

Se congela antes de abrir la elección y de él se deriva el `election_id`. Un lote de urna
solo se acepta si la urna y su clave están en el manifiesto congelado, como urna asignada
a la mesa o como urna de reserva.

### 7. Urna enchufable y hardware detrás de interfaces

La urna habla con los servidores solo por dos operaciones:

1. **Alta y provisión**, antes de la jornada: registro de la urna y su clave de firma, y
   descarga del manifiesto, de la clave pública de la elección, del padrón por banca de
   sus mesas y de sus sesiones, o de su recorrido si es itinerante (decisión 6). La urna
   mide la diferencia entre su reloj y el del servidor y guarda la medición firmada en el
   diario, con su incertidumbre (decisión 2). Sin esa medición no abre. Se aprovisiona
   dentro de los 14 días previos al fin de su última sesión o de su recorrido; si no, no
   abre. Como la provisión tiene que ser antes de la primera sesión, todas las sesiones de
   la urna quedan dentro de esos 14 días y la cota de la decisión 2 vale para cada una. Un
   recorrido de más de 14 días no entra en una sola provisión. Si las mismas mesas siguen
   en los tramos siguientes, se aprovisiona de nuevo la misma urna entre tramos, y conserva
   su diario y el consumo de bancas. Si no, se divide en recorridos con mesas distintas,
   cada una con su propia urna, porque cada mesa tiene una sola urna asignada. Una mesa
   solo pasa a otra urna como reemplazo por falla, con las reglas de las urnas de reserva.
   En los dos casos cada tramo queda entre dos mediciones del reloj.
2. **Entrega del lote**, al cierre, firmado y por TLS mutuo, con la segunda medición del
   reloj, firmada y guardada en el diario igual que la primera.

El reloj de la urna tiene una deriva máxima declarada en el perfil del hardware, que la
ingesta usa para la cota de error de la decisión 2. Como la urna corrige sus decisiones de
la jornada con la medición de la provisión (regla 2 de concurrencia), el error que le
queda es la deriva desde esa medición: a lo sumo la cota de la decisión 2, unos 4 minutos
si se aprovisionó 14 días antes. Por eso el procedimiento de la mesa aprovisiona la urna el
día anterior a su primera sesión siempre que se pueda, con lo que el error queda en unos
17 segundos. Mientras no haya un valor medido en
banco para la plataforma, se usa 200 ppm (unos 17 segundos por día), el peor caso de un
reloj de cristal típico en todo el rango de temperatura.

En el hardware real la clave de firma de la urna se genera y queda en el TPM, y no sale
de él (documento de la urna, secciones 2.2 y 3.4). Su algoritmo es una decisión abierta
(documento de la urna, Tabla 7): la Especificación Criptográfica declara claves Ed25519
para las urnas, pero falta verificar en banco si el TPM de la plataforma firma con
Ed25519; si no, la urna firma con ECDSA P-256 y el manifiesto declara el algoritmo de cada
clave de urna. Mientras tanto `internal/election` usa Ed25519 y la urna simulada guarda su
clave en disco.

Esta clave es solo del canal presencial. En el canal remoto el dispositivo del votante no
tiene clave de firma ni firma nada: cifra la papeleta y genera sus pruebas. Lo que se firma
en ese canal es la promesa de aceptación del servidor y los checkpoints de FARO, con las
claves Ed25519 que declara el manifiesto.

Una urna de reserva se aprovisiona igual que las demás (registro, manifiesto y clave
pública) pero sin padrón. Al reemplazar, recibe en el medio de traspaso el padrón por
banca de la mesa junto con el diario sellado de la urna anterior y, antes de habilitar a
nadie, verifica que coincida con la huella del padrón de esa mesa en el manifiesto
congelado; si no coincide, no se habilita y se aplica la contingencia. Así ninguna urna
guarda padrones de mesas que no atiende.

El traspaso entre urnas usa un **medio de traspaso** declarado en el manifiesto por su
identificador. Es el único medio extraíble que la urna acepta, y solo en modo reemplazo.
La urna anterior escribe en él su diario sellado, con la cadena de copias que recibió, y
el padrón por banca de la mesa, firmados con su clave y cifrados para las urnas de reserva
declaradas en el manifiesto. Si la urna anterior no puede hacer esa exportación, no hay
reemplazo: la mesa sigue con la contingencia del reglamento y los discos de esa urna
quedan en custodia. El medio de traspaso es una excepción al bloqueo de almacenamiento USB
de la Tabla 1 del documento de la urna y debe aprobarse en el documento de requerimientos
air-gapped. Queda abierto si los votos de una urna que no pudo exportar se recuperan
después: depende de si su disco tiene una clave de recuperación además del TPM, y lo
decide el equipo con Stefano.

**Papeles de la urna (22/12/2026).** La urna imprime dos papeles que solo comparten el
nombre de la elección (documento de la urna, sección 2.2). El papel de control (VVPAT) lleva la opción
elegida, el nombre de la elección y la mesa; el votante lo revisa por la ventana de la
impresora y lo confirma o lo rechaza. No lleva código de verificación, hash, hora, número
correlativo, banca, sesión, parada, QR ni logo. Los dos casos caen sueltos al mismo cajón sellado:
el rechazado lleva la banda «ANULADO» y en el recuento se separa y no se cuenta. En el
recuento no se puede saber a qué intento pertenece cada tira, porque el papel no lleva
número, así que se clasifica con la misma regla que la mesa usó para responder sobre la
ventana: una tira con banda que tiene algo impreso del papel de control, con la opción o
sin ella, cuenta como un papel anulado, aunque lleve más de una banda por cortes
repetidos; una tira que solo tiene bandas es una banda suelta. Los papeles anulados se
concilian con los intentos de impresión anulados con un papel en la ventana, contando
cada intento una sola vez: los rechazos, que siempre tienen papel, más los intentos que
la recuperación o el plazo registraron con un papel completo o incompleto; las
anulaciones de recuperación de un voto que quedó en un solo disco no tienen papel y quedan
fuera de esa cuenta. La urna escribe en los dos discos, antes de imprimir, cada banda que
va a imprimir con el número de intento, así que las bandas sueltas se cuentan aparte y su
número no puede superar las bandas registradas que no quedaron sobre un papel; el acta
anota las dos cuentas. La impresora térmica no puede tapar lo que ya imprimió ni
retroceder el papel, así que el ocultamiento de un papel anulado es de procedimiento: en
el recuento, apenas aparece un papel con banda, quien lo encuentra lo dobla con la cara
impresa hacia adentro sin leerlo en voz alta ni mostrarlo, y los papeles doblados se
cuentan y se cierran en un sobre firmado por la mesa que solo se abre por orden de la
comisión electoral o en una auditoría. El acta anota rechazos, anulaciones por plazo y
recuperaciones sin identificar al votante. Con la reimpresión solo para papeles
incompletos, los papeles anulados que muestran la opción elegida quedan reducidos a los
del plazo y a impresiones cortadas a medias; ese riesgo residual queda aceptado y escrito. La
urna solo reimprime el papel de control después de imprimir «ANULADO» sobre el anterior, y
la reimpresión no lleva marca, para que nunca haya dos papeles válidos del mismo voto ni
una marca que el papel del cajón comparta con el comprobante. Después de la confirmación, una segunda impresora del mismo modelo entrega el
comprobante del votante, con el código de verificación (Especificación Criptográfica,
sección 4.9), el nombre de la elección y la fecha, sin la opción, la mesa ni la hora. Si
el papel de control llevara el código, quien abra el cajón podría ligar la opción de
cualquiera que le muestre su comprobante; la hora y el orden permitirían cruzar el papel
con el diario o con la fila, por eso la mesa mezcla los papeles antes del recuento. Una
falla de la impresora del comprobante no detiene la emisión: la mesa la anota en el acta
y la pantalla final muestra el código. Cada impresora se identifica por su número de serie
USB, declarado en el perfil del hardware, y la urna solo manda el papel de control al
dispositivo con el número de la impresora de control y el comprobante al dispositivo con el
número de la impresora del comprobante, así la opción nunca sale por la impresora del
comprobante. Si falta la impresora de control o su número no coincide, la urna no abre. Si
falta la impresora del comprobante o su número no coincide, la urna abre igual, no manda
nada a ese dispositivo, la mesa lo anota en el acta y la pantalla final muestra el código.

El TPM, el lector de tarjeta y las dos impresoras (papel de control y comprobante) están
detrás de interfaces con implementaciones simuladas, así que todo se desarrolla y se
prueba sin el hardware. La aplicación va en `cmd/agora-urna`; la web, en `web/`.

### 8. Facilidad de uso como requisito de entrada

El votante remoto entra por el enlace público de la elección, que la organización difunde
por sus canales, y escribe su número de cédula. ÁGORA comprueba primero que el número esté
en el padrón y que esa banca no haya votado; recién entonces abre una verificación de
documento y selfie con prueba de vida en un proveedor externo (Didit por defecto, con el
costo trasladado a la organización), que tiene que devolver el mismo número de documento.
Hay límite de intentos por número y por IP, y no hay segundo factor. Como el número de
cédula no es secreto y cualquiera puede escribir el de otra persona, ÁGORA no revela el
estado de participación antes de autenticar: un número que no está en el padrón o cuya
banca ya votó recorre las mismas pantallas, con la misma respuesta y el mismo tiempo que uno
habilitado, pero sin abrir una verificación real en el proveedor (no se le envían datos ni
se le paga). El rechazo llega al final con un único mensaje que no distingue entre «no figura
en el padrón», «ya votó» y «la verificación no coincidió». El votante no instala
nada ni crea una cuenta. Antes de la elección se ofrece un simulacro (decisión 6) para que
practique.

El enlace individual de un solo uso con código por correo o SMS queda solo como respaldo
para cuando el proveedor se cae, apagado por defecto. Lo activan el administrador con la
aprobación de la autoridad organizadora, y la activación queda como acto firmado de la
elección, publicado con su evidencia y sin entrada en FARO. Solo funciona si la
organización cargó correo o teléfono en el padrón antes de abrir.

Los roles críticos de la organización (administrador, autoridad organizadora, autoridades
de claves y auditor o delegado de lista con cuenta) entran siempre con la cédula en un
lector USB y su PIN, y la vuelven a usar en cada acción crítica. Agesic no ofrece un
componente para leer la cédula desde el navegador, así que ÁGORA construye uno sobre
Web eID para Windows, macOS y Linux.

La interfaz cumple WCAG 2.2 nivel AA y se prueba con socios reales antes de cada elección
piloto.

Motivo: en la validación con sindicatos (FUECYS) la barrera principal no es la seguridad
sino la facilidad de uso. ID Uruguay no da altas en producción a privados (decisión 3), y
un enlace con código solo prueba el acceso a un teléfono o a un correo. El detalle está en
el documento "Autenticación del votante en ÁGORA (diseño)" y en la sección 4.14 de la
Segunda Entrega de Ingeniería.

### 9. Métricas de participación

Durante la elección, el administrador ve la participación agregada por hora y por mesa o
canal, y puede programar recordatorios para quienes todavía no votaron.

Las métricas en vivo y los recordatorios de "todavía no votaste" cubren solo el canal
remoto. Las mesas de ÁGORA Urna aparecen en las métricas cuando llega su lote, al cierre
de la urna (en una urna itinerante, al final del recorrido), con la misma supresión de
celdas. La urna no transmite nada durante la jornada (decisión 7). Los avisos
informativos de horario y lugar de las sesiones o paradas de una urna se pueden enviar a
todo el padrón de esas mesas, porque salen del manifiesto y no del estado de consumo.

Una celda de las métricas se suprime si tiene menos de 5 votantes o menos de 5
habilitados que no votaron, para que no se pueda inferir quién votó ni quién no. Los
totales y subtotales se muestran solo si no permiten despejar una celda suprimida por
resta (supresión secundaria). Lo mismo vale entre cortes sucesivos, que se toman a horas
fijas, uno por hora. Cada celda tiene un valor vigente, que no es el conteo real sino la
suma de los votos de las franjas en que votaron 5 o más de sus habilitados. En cada corte,
si en la última franja (desde el corte anterior) votaron 5 o más, el valor vigente sube
exactamente en esa cantidad; si votaron menos de 5, no cambia, y esos votos no se
publican en vivo nunca, ni sumados con los de una franja posterior: quedan solo en el
total del escrutinio. Así cada salto publicado es el conteo de una sola franja con 5 o
más votos, y un salto nunca delata a quien votó en una franja en la que podían votar menos
de 5. Las dos reglas más simples fallan: comparar contra el último valor publicado, con 20
habilitados y valores reales de 5, 9 y 10, publica 5, 5 y 10, y si solo Alicia podía
votar en la última franja el salto la delata; publicar el valor real cuando la última
franja trae 5 o más, con valores reales de 5, 6 y 11 donde solo Alicia podía votar en la
segunda franja, publica 5, 5 y 11, y el 11 la delata. Con el valor vigente se publica 5,
5 y 10. Los subtotales y el total no se
calculan con el conteo real: son la suma de los valores vigentes de sus partes, también de
las suprimidas, que tienen valor vigente aunque no se muestre. La supresión primaria y la
secundaria se aplican sobre los valores vigentes. Así un total nunca dice nada que sus
partes no digan. Por ejemplo, con tres mesas de 20 habilitados, si el corte anterior
publicó A=5, B=5 y C=5, con total 15, y en la última franja votaron 5 en A, 1 en B y 4 en
C, el corte nuevo publica A=10, repite B=5 y C=5 y publica total 20, la suma de lo
publicado, aunque el real sea 25. Un total real dejaría despejar que B y C sumaron entre 1
y 4 votantes cada una. El costo es que los votos de las franjas con menos de 5 no se ven
en vivo, así que el valor vigente queda atrás del real, sin límite fijo, y la diferencia
solo aparece en el escrutinio. Así
ninguna resta entre totales y desgloses, de un corte o entre cortes, aísla a menos de 5
votantes. La regla cubre las métricas en vivo entre sí. El total por mesa del escrutinio,
combinado con el último corte en vivo, dice cuántos votos no se publicaron en vivo (los
de franjas con menos de 5 y los posteriores al último corte), como una planilla de
participación por hora en una elección en papel: quien sepa por fuera que en todas esas
franjas solo podía votar una persona lo puede deducir. Evitar también eso pide agregar
ruido a los conteos (privacidad diferencial), que queda fuera de Lite y Pro.
En la práctica, una mesa o canal con menos de 10 habilitados nunca muestra desglose durante la
votación. Esta regla vale para las métricas
en vivo; el total de votantes por mesa en el escrutinio se publica según el reglamento de
cada organización, como en un acta en papel. Las métricas nunca exponen el contenido del
voto ni el orden de emisión.

## Concurrencia y condiciones de carrera

Reglas generales, que valen para todo el código:

1. Orden único de bloqueos: elección, mesa o canal, banca y acceso. Nunca al revés.
2. Toda decisión del servidor que depende del tiempo lee el reloj del servidor después de
   obtener los bloqueos. La urna no tiene red durante la jornada: decide con su propio
   reloj, dentro del hilo de consumo, el inicio y el fin de la sesión y la cancelación a
   los 5 minutos. Para esas decisiones suma a la hora de su reloj la diferencia medida en
   la provisión (decisión 7), así que habilita hasta el fin de la sesión según la hora del
   servidor y no según su reloj crudo. No cambia la hora del reloj: el diario guarda la
   hora cruda y la ingesta la corrige y la controla con las mediciones de la decisión 2.
3. Todo cambio de estado es una actualización condicional sobre el estado esperado, con
   restricciones `UNIQUE` y `CHECK` en PostgreSQL.
4. Toda operación que se puede repetir es idempotente por una clave: `ballot_hash`, hash
   del lote, índice de autoridad o secuencia del acto.
5. Un solo escritor por log de FARO y un solo hilo de consumo por urna.
6. Las pruebas de concurrencia corren con `go test -race` y con pruebas de estrés contra
   PostgreSQL real.

| ID | Situación | Control | Paquete |
|---|---|---|---|
| C-01 | Doble envío con el mismo acceso o la misma banca. | Bloqueo de banca y consumo como actualización condicional sobre la banca sin consumir; `UNIQUE` sobre la banca consumida. | `internal/httpapi`, `internal/storage` |
| C-02 | Reintento con la solicitud original en curso. | Mismo `ballot_hash` devuelve la misma promesa; otro `ballot_hash` se rechaza. | `internal/httpapi`, `internal/storage` |
| C-03 | Aceptación en curso contra cierre, pausa por plazo de inclusión y prórroga. | Bloqueo compartido de la elección para aceptar y exclusivo para cerrar, pausar o prorrogar. | `internal/httpapi`, `internal/election` |
| C-04 | Dos prórrogas simultáneas. | `UNIQUE (election_id, secuencia)` y hash del acto previo. | `internal/election`, `internal/storage` |
| C-05 | Reemisión de acceso contra consumo. | Mismo bloqueo de banca; la reemisión exige la banca sin consumir e invalida el acceso anterior. | `internal/storage` |
| C-06 | Reemplazo de titular por suplente contra consumo. | Mismo bloqueo de banca; el reemplazo exige que el titular no haya votado. | `internal/storage` |
| C-07 | Código de un solo uso en paralelo. | Contador atómico con tope. | `internal/httpapi`, `internal/storage` |
| C-08 | Dos relays de la outbox. | `FOR UPDATE SKIP LOCKED` con concesión que vence. | `internal/storage`, `internal/faro` |
| C-09 | Checkpoints de FARO fuera de orden. | Solo se acepta uno más grande, con prueba de consistencia y k cofirmas. | `internal/faro` |
| C-10 | Más de un escritor en FARO. | Un solo escritor por log (regla 5); un segundo proceso no obtiene el bloqueo del log y no escribe. | `faro` |
| C-11 | Edición del padrón contra congelamiento del manifiesto. | Bloqueo exclusivo de la elección para congelar; la edición es condicional sobre el manifiesto sin congelar. | `internal/election`, `internal/storage` |
| C-12 | Parciales de descifrado concurrentes. | Agregado fijado por hash y `UNIQUE (election_id, autoridad)`. | `internal/election`, `internal/storage` |
| C-13 | Acumulador compartido en la agregación en paralelo. | Cada hilo suma en su propio acumulador y se combinan al final; el resultado no depende del orden. | `crypto/tally` |
| C-14 | Original, copia y reenvío de un lote al mismo tiempo. | Bloqueo por mesa con máquina de estados; el reenvío es idempotente por el hash del lote. | `internal/batch` |
| C-15 | Dos lotes de una misma urna de reserva para mesas distintas. | Bloqueo de la urna de reserva; las dos mesas pasan a la comisión. | `internal/batch` |
| C-16 | El original llega mientras el cierre decide usar la copia. | Mismo bloqueo por mesa que C-14; usar la copia es una transición condicional. Un original que llega antes de que termine el cierre se compara con la copia: si no coincide, la mesa pasa a la comisión y el cierre no termina. Solo uno que llega después del cierre se archiva o se registra como incidente (decisión 3). | `internal/batch`, `internal/election` |
| C-17 | Doble toque, corte de energía o fin de sesión en la urna. | Un solo hilo de consumo; la entrada del diario se sincroniza en los dos discos antes del papel de control; una habilitación sin voto registrado no consume la banca; un papel de control rechazado anula la entrada en los dos discos y libera la banca; un voto en los dos discos sin confirmar a los 5 minutos del fin de sesión, también si la urna reinicia después de ese plazo, se anula por plazo con lo que la mesa ve en la ventana y la banda ANULADO; un intento de impresión o una respuesta de la mesa que falta en un disco se copia antes de seguir; al reiniciar, una última anulación por rechazo o por plazo vuelve a imprimir la banda ANULADO, una última entrada que cuenta sin confirmación registra en los dos discos lo que la mesa ve en la ventana para ese intento de impresión; con un papel completo el votante lo confirma o lo rechaza sin reimprimir, y con uno incompleto o ninguno la urna imprime ANULADO y después reimprime el papel de control sin marca, y una última entrada confirmada reimprime el comprobante del votante, o muestra el código si esa impresora falla; una entrada de voto que está en un solo disco se anula primero en ese disco y después se copia con su anulación al otro, sin consumir la banca, y una anulación que falta en un disco se copia, así que un segundo corte no hace contar el voto; el cierre de sesión se escribe después del voto en curso o de su cancelación a los 5 minutos (decisión 3). | `cmd/agora-urna` |
| C-18 | Métricas leídas mientras se aceptan votos. | Cada corte se lee en una sola consulta o en una transacción `REPEATABLE READ`, para que totales y desgloses salgan de la misma instantánea; el valor vigente de una celda sube solo en el conteo de la última franja, si esa franja trae 5 o más votos, y los votos de franjas con menos de 5 no se publican en vivo, y los subtotales y el total son la suma de los valores vigentes de sus partes, no el conteo real (decisión 9). | `internal/httpapi`, `internal/storage` |

Ninguna fila coordina el canal remoto con una mesa sin red, y no hace falta: "una banca,
un canal" (decisión 3) hace que los conjuntos de bancas de cada canal sean disjuntos, así
que una banca no puede consumirse en el servidor y en una urna sin red a la vez. Eso es lo
que evita el doble voto entre el canal remoto y una mesa sin red, sin bloqueos compartidos
entre los dos.

## `crypto/` es público, `internal/` no

`crypto/` es la superficie auditable. Es de lectura pública (source-available, solo
auditoría) porque el argumento del proyecto es que un tercero pueda verificar un escrutinio
sin ejecutar nuestro servidor, no porque esté licenciado para que terceros lo importen o
reutilicen. Todo lo que se agregue ahí es, en la práctica, una promesa de estabilidad de
API.

`internal/` es pegamento del servicio: configuración, almacenamiento, HTTP. El compilador
de Go impide que se importe desde afuera, que es exactamente lo que queremos.

Regla práctica: **si un auditor lo necesita para recomputar un resultado, va en `crypto/`.
Si no, va en `internal/`.**

## Capas

```
cmd/agora-api    cmd/agorakit    cmd/agora-urna    web/
      │                │                │            │
      ├──── internal/ ─┤                │            │   configuración, HTTP, almacenamiento,
      │                │                │            │   cliente FARO, habilitación, ceremonia
      │                │                │            │
      └─────────── crypto/ ─────────────┴── (wasm) ──┘   grupo, ElGamal, ZKP, umbral,
                                                         papeleta, cómputo
```

Las capas superiores dependen de las inferiores y nunca al revés. `crypto/` no importa
nada de `internal/`.

### Regla de `crypto/`: sin E/S y portable

`crypto/` **no hace E/S**: no abre sockets, no lee ni escribe archivos, no lee variables de
entorno ni el reloj, y no registra logs. La aleatoriedad entra como un `io.Reader`
recibido por parámetro. Eso lo hace testeable de forma determinista y auditable sin leer
el resto del sistema.

Además, **todo `crypto/` tiene que compilar** en los dos destinos fuera del servidor:

```console
$ GOOS=js GOARCH=wasm go build ./crypto/...                     # navegador
$ GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./crypto/...   # urna
```

Ningún cambio en `crypto/` puede romper esa compilación. Un paquete que necesite cgo,
syscalls o E/S no va en `crypto/`.

## Convenciones

Las mismas en todos los repositorios de la plataforma, para que se lean como un solo
proyecto:

- **Comentarios de código en inglés**, siempre. La documentación de usuario (README,
  `docs/`) en español.
- Doc comment de paquete extenso, con un párrafo de justificación y citas académicas en
  formato autor/venue/año.
- `fmt.Errorf` con prefijo `paquete: ` en minúscula y envoltura con `%w`. Sin errores
  centinela ni tipos de error propios, salvo donde una capa superior necesite distinguir
  casos (y entonces se documenta por qué).
- Constructores `New<Tipo>`. Interfaces solo donde se ganan el lugar: las de las
  decisiones 2, 3, 4 y 7 se lo ganan porque tienen más de una implementación prevista.
- Tests en el mismo paquete, solo con la biblioteca estándar, sin testify. Bucles
  exhaustivos sobre entradas chicas antes que tablas de casos. Vectores conocidos inline.
- `panic` reservado para invariantes documentadamente inalcanzables.
- Fuera de `crypto/`: `context.Context` en todo camino de E/S, y logging estructurado con
  `log/slog`.

## Dependencias

En `development` hay **una sola dependencia directa**: `github.com/gtank/ristretto255`.
Eso es intencional. La superficie de dependencias de un sistema de votación forma parte de
su modelo de amenazas, y cada módulo agregado es código que hay que confiar o auditar.
Antes de agregar uno, la pregunta es si la biblioteca estándar alcanza.

Hay dos más planificadas, que todavía no están en `development`: entran con el PR #33
(manifiesto de elección v2), que agrega el paquete `internal/election`. Se usan solo en ese
paquete y fuera de `crypto/`:

- `golang.org/x/text` (`unicode/norm`), para rechazar textos del manifiesto que no estén
  en NFC, como exige la sección 3.1 de la Especificación Criptográfica. La biblioteca
  estándar de Go no trae normalización Unicode.
- `filippo.io/edwards25519`, para validar que cada clave Ed25519 del manifiesto sea un
  punto válido, con codificación canónica y que no sea de orden pequeño. Ya era
  dependencia indirecta de `github.com/gtank/ristretto255`, así que no suma código nuevo
  que confiar: solo pasa a ser directa.

Las dependencias que se prevén se aíslan donde se usan, para que el núcleo criptográfico
siga siendo verificable por sí solo:

- `github.com/transparency-dev/tessera`, como cliente de lectura del log, detrás de
  `internal/faro`.
- El driver de PostgreSQL, detrás de `internal/storage`.
- Fyne y las bibliotecas de TPM y periféricos, solo en `cmd/agora-urna` y sus paquetes.

## Qué falta

Siguiendo las fases de la hoja de ruta. Entre paréntesis, dónde va cada pieza.

**Fase 1. Papeleta y cómputo** (07/12 al 20/12)

1. Papeleta como unidad: codificar una selección, cifrarla, probarla con el `election_id`
   dentro del desafío Fiat-Shamir, verificarla y serializarla de forma canónica, con
   vectores de prueba (`crypto/ballot`). La serialización define la entrada del log, así
   que es consenso.
2. Agregación homomórfica en streaming y lectura del conteo por baby-step/giant-step
   (`crypto/tally`).
3. Prueba de Chaum-Pedersen para cada descifrado parcial, verificada antes de combinar
   (`crypto/threshold`).
4. CI que verifica que `crypto/` compila a WebAssembly y para la urna, y que no hace E/S
   (`.github/workflows`).

**Fase 2. Elección, habilitación y claves** (21/12 al 10/01)

1. Manifiesto canónico con canales, mesas y urnas, sesiones por canal y mesa, recorridos
   itinerantes, padrón por banca, indicador de simulacro, congelamiento y `election_id`
   (`internal/election`).
2. Interfaz de habilitación e implementación Lite: token con emisión, reemisión y consumo
   único (`internal/eligibility`, `internal/token`).
3. Interfaz de ceremonia e implementación Lite: dealer con reparto verificado
   (`internal/ceremony`, expuesta en `cmd/agorakit`).
4. Padrón, tokens y outbox en PostgreSQL (`internal/storage`).

**Fase 3. Emisión y registro** (11/01 al 31/01)

1. Canal remoto: aceptación atómica + outbox (`internal/httpapi`).
2. Consumo por banca, con registro auditable del reemplazo de titular por suplente
   (`internal/eligibility`, `internal/storage`).
3. Ingreso de lotes de urna: verificación de firma, cadena de hashes y diarios espejo, con
   lotes de prueba generados por software (`internal/httpapi`, `internal/batch`).
4. Cliente de FARO con verificación de checkpoints e inclusión, y acuse pendiente
   (`internal/faro`).
5. Registro de las métricas de participación agregadas en el servidor (mesa, sesión, canal
   y franja de una hora), con supresión de celdas y de complementos menores a 5 y de
   cambios menores a 5 entre cortes, sin vínculo con la papeleta (`internal/httpapi`, `internal/storage`).
6. Pruebas de concurrencia de C-01 a C-13 con `go test -race` y pruebas de estrés contra
   PostgreSQL real (sección "Concurrencia y condiciones de carrera", en el paquete de
   cada fila).

**Fase 4. Cierre, escrutinio y auditoría** (01/02 al 14/02)

1. Cierre coordinado, conciliación entre aceptados y publicados, parciales por umbral con
   pruebas y publicación de la evidencia (`internal/election`, `cmd/agorakit`).

**Fase 5. Web de administración y de votantes** (15/02 al 07/03)

1. Panel de administración y cliente del votante con cifrado local en WebAssembly
   (`web/`, cargando `crypto/` compilado a wasm).
2. Acceso por el enlace público con número de cédula y verificación con el proveedor,
   respaldo con enlace y código apagado por defecto, simulacro y pruebas de
   accesibilidad WCAG 2.2 AA (`web/`, `internal/httpapi`).
3. Panel de participación en vivo del canal remoto en la web de administración, y
   recordatorios de "todavía no votaste" por correo o SMS a los contactos que la
   organización cargó en el padrón (`web/`, `internal/httpapi`).
4. Inicio de sesión de los roles críticos con cédula, lector y PIN, y la misma
   verificación en cada acción crítica, con el componente nativo sobre Web eID
   (`web/`, `internal/httpapi`).

**Fase 6. Endurecimiento y release v1.0 (Lite)** (08/03 al 21/03)

1. Test E2E en CI, revisión de seguridad, piloto con una organización real, promoción a
   `main` y tag `v1.0.0`.
2. La ingesta de lotes verifica las sesiones declaradas; urna itinerante con recorrido
   (`internal/batch`, `internal/election`).

**Fase 7. Pro (v1.1)** (29/03 al 02/05)

1. DKG de Pedersen como segunda implementación de la ceremonia (`internal/ceremony`,
   apoyado en `crypto/threshold`).
2. Credenciales institucionales como segunda implementación de la habilitación
   (`internal/eligibility`).
3. Uso del modo Diferido de FARO.

**Fase 8. Urna (v1.2)** (03/05 al 13/06)

1. Alta y provisión de la urna contra el servidor: registro de la urna y su clave de
   firma, y descarga del manifiesto y de la clave pública (`internal/httpapi`).
2. Aplicación de la urna (Go + Fyne): papeleta con el mismo `crypto/`, diario encadenado
   en dos discos, habilitación con tarjeta, papel de control (VVPAT) y comprobante del
   votante, y firma y entrega del lote con TLS mutuo. TPM, lector e impresoras simulados
   (`cmd/agora-urna`).
3. Mesas, urnas y seguimiento de lotes recibidos en el panel de administración (`web/`).
4. Elección mixta (remota + presencial) de punta a punta en agora-test.
5. Métricas de participación de las mesas de urna, que aparecen al cierre con su lote
   (`internal/batch`, `web/`).
6. Urnas de reserva: provisión sin padrón, medio de traspaso, carga de la cadena de
   diarios, reglas de ingesta (espera, copia, cadena, doble uso de una reserva y original
   que llega después del cierre) y flujo de la comisión electoral (`cmd/agora-urna`,
   `internal/batch`, `internal/election`).
7. Medición del reloj en la provisión y en la entrega, ventana de 14 días para
   aprovisionar, cancelación de la habilitación a los 5 minutos del fin de la sesión,
   conciliación de los dos diarios al reiniciar tras un corte de energía, y
   pruebas de C-14 a C-17, de la deriva del reloj con su cota de error, de la corrección
   de la hora en las decisiones de la jornada, del rechazo y la reimpresión del papel de
   control y del comprobante, y de un segundo corte durante la recuperación
   (`cmd/agora-urna`, `internal/httpapi`, `internal/batch`).

Los nombres de paquete de `internal/` son la ubicación prevista; el PR que crea cada uno
puede ajustarlos si lo justifica, actualizando este documento.

El trabajo de FARO de cada fase (`faro-verify`, autenticación de escritura, modo
Restringido, testigos, modo Diferido, verificación en el navegador) se sigue en su propio
repositorio.
