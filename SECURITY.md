# Política de seguridad

## Uso permitido

ComplianceFlow es un proyecto de portafolio. Se probó **solo** en un laboratorio propio (empresa ficticia Acme Andina)
con evidencia sintética: nombres inventados, correos en el dominio reservado `.test` y CVE de ejemplo.

- La correspondencia entre controles y requisitos de ISO 27001, NIST CSF 2.0 y la Ley 1581 la hice yo para este
  laboratorio. **No es asesoría legal ni reemplaza una auditoría ni una certificación.** Los títulos de los requisitos
  son resúmenes propios, no el texto oficial de las normas.
- `lab/web/brechas.conf` es una tienda mal configurada **a propósito**. El compose no la publica.

## Reportar una vulnerabilidad

Abre un aviso privado en la pestaña **Security → Report a vulnerability** de este repositorio. No publiques el detalle en
un issue. Incluye pasos para reproducir y el impacto. Respondo en un máximo de 7 días.

## Prácticas del proyecto

- Ningún token ni contraseña vive en el repositorio. El compose genera el token de ingesta y los de analista de forma
  aleatoria en un volumen de Docker.
- Sin evidencia no hay "cumple": si un archivo falta o no tiene la forma esperada, la verificación queda en `error`.
- Cada reporte lleva la huella SHA-256 del paquete de evidencia, y `complianceflow verify` detecta cualquier cambio.
- Aceptar un riesgo exige token de analista, un motivo y un vencimiento de máximo 180 días; revocarlo y registrar
  evidencia manual también. Todo queda en la auditoría con quién y cuándo.
- Contenedores sin root; panel servido por nginx sin privilegios con CSP estricta; solo se publica en `127.0.0.1`.
- CI con pruebas, métricas que fallan si el motor se equivoca, y escaneo de código, secretos y dependencias.
