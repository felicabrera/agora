# Autenticación con la cédula (voto remoto)

El votante firma con su cédula un desafío del servidor desde la app de ÁGORA, y
`agora-api` verifica la firma y el certificado. Implementa las secciones 2.3 a 2.5 del
diseño de autenticación del votante: el resultado es el número de cédula del titular,
que la habilitación busca en el padrón.

## Estado

Disponible: el desafío, la verificación y los límites de intentos (`internal/cedula`) y
el endpoint que emite el desafío. Falta la búsqueda en el padrón y el acceso de un solo
uso, así que todavía no hay un endpoint que reciba la firma. Ese endpoint va a llamar a
`cedula.Service.Authenticate` y necesita la dirección del cliente tomada de un proxy de
confianza, porque detrás de nginx la conexión TCP es la del proxy.

## Configuración

Sin estas variables la función está apagada y sus rutas no existen. Las cuatro primeras
van juntas: con solo algunas, el servidor no arranca.

| Variable | Qué es |
|---|---|
| `AGORA_CEDULA_ROOT` | Archivo (DER o PEM) del certificado de la Autoridad Certificadora Raíz Nacional |
| `AGORA_CEDULA_ROOT_SHA256` | Su huella SHA-256 en hexadecimal, con o sin `:` |
| `AGORA_CEDULA_ISSUER` | Archivo del certificado de la Autoridad Certificadora del Ministerio del Interior |
| `AGORA_CEDULA_ISSUER_SHA256` | Su huella SHA-256 |
| `AGORA_CEDULA_CRL_URL` | Lista de revocación. Por defecto `http://ca.minterior.gub.uy/crls/ca.crl` |

Los certificados nunca se bajan de la red: se leen del disco al arrancar y se comparan con
la huella configurada. Conviene obtener la huella por un camino distinto del que entregó
el archivo.

## Desafío

```
POST /v1/elections/{election_id}/cedula/challenge      (público: /api/v1/...)
```

`election_id` son 64 caracteres hexadecimales en minúscula. No lleva cuerpo.

```json
{"challenge":"AGORA-AUTH/v1\npurpose=authentication\n...","seal":"base64","expires_at":"2027-03-01T12:02:00Z"}
```

La app firma los bytes de `challenge` tal como llegan (RSA PKCS#1 v1.5 sobre su SHA-256)
y devuelve `challenge`, `seal`, el certificado y la firma.

| Respuesta | Significa |
|---|---|
| `200` | Desafío emitido, válido 2 minutos |
| `400 {"error":"invalid_election"}` | El identificador no tiene el formato de un `election_id` |
| `404` | La función no está configurada |
| `503 {"error":"unavailable"}` | No hay una lista de revocación vigente |

## Verificación

En este orden, y se detiene en el primer fallo:

1. El servidor emitió ese desafío y no venció.
2. La firma corresponde a la clave pública del certificado (RSA de 2048 bits o más).
3. El certificado fue emitido por la autoridad del Ministerio del Interior configurada,
   que encadena hasta la raíz configurada, todos están vigentes y toda la cadena permite
   autenticación de cliente.
4. No figura en la lista de revocación.
5. El certificado del titular permite firma digital y autenticación de cliente.
6. El desafío no se usó antes.
7. El `serialNumber` del titular es `DNI` seguido del número de cédula, sin puntos ni
   guion (Política de Certificación de Persona Física de la UCE, 3.1.1.1). Los
   certificados emitidos con pasaporte se rechazan.

## Qué guarda

Nada de la cédula. El certificado, la firma y el número de cédula viven en memoria
mientras dura el pedido y no se escriben en los logs. En memoria queda, mientras el
desafío no venció, el nonce de cada desafío ya respondido, y un contador por titular bajo
un HMAC del número con una clave que muere con el proceso. Ninguno de los dos se borra
justo al vencer: el contador deja de contar a los 10 minutos, pero su entrada se descarta
recién cuando llega una clave nueva y la tabla está llena, y los nonces usados se podan
en una respuesta posterior, pasada una ventana más del desafío. Pueden quedar en memoria
hasta que el proceso termine, y nunca guardan nada de la cédula.

## Decisiones

- **El desafío no ocupa memoria.** El servidor lo devuelve con un sello (HMAC con una
  clave del proceso) en lugar de anotar cada uno que emite, así que pedir desafíos en
  masa no llena ninguna tabla. El nonce se anota recién cuando una cédula válida lo
  responde. Al reiniciar, los desafíos pendientes dejan de valer. Sirve para un solo
  proceso de `agora-api`; con varios habrá que compartir la clave y los nonces.
- **Un intento fallido no quema el desafío.** Solo lo consume una respuesta que pasa
  todas las comprobaciones, y una sola vez.
- **Límites.** 120 intentos cada 10 minutos por dirección (un `/64` en IPv6), para que
  entren muchos votantes detrás de una misma red, y 5 firmas aceptadas cada 10 minutos
  por titular. El segundo se cuenta después de que la cédula probó la firma: si no,
  cualquiera con el certificado público de otra persona podría dejarla sin votar.
- **Revocación.** La lista se descarga al arrancar y cada 2 horas, que es el plazo en el
  que la autoridad publica una revocación, pidiendo solo si cambió. Se usa solo si la
  firmó la autoridad configurada, es completa, está vigente y no tiene extensiones
  críticas que este código no aplique (una lista que limita lo que cubre no prueba que un
  certificado no esté revocado). Si una descarga falla se
  sigue usando la anterior hasta su próxima actualización, una más vieja nunca reemplaza
  a una más nueva, y sin una lista vigente no se acepta ninguna cédula.
