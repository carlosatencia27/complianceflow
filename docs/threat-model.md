# Modelo de amenazas (STRIDE) — ComplianceFlow

Alcance: el motor de verificación, el paquete de evidencia, la API del panel, la base de datos, el panel y el
laboratorio, tal como corren con `docker compose up` en el laboratorio de Acme Andina (empresa ficticia).

## Activos

- **El resultado de cumplimiento**: decide si la empresa dice "cumplo" ante un cliente, un auditor o la SIC. Un falso
  "cumple" es el peor error posible.
- **La evidencia** y su huella: es lo que respalda cada resultado.
- **El catálogo** (`catalog/`): qué se verifica, con qué umbral y qué requisito cubre.
- **Los riesgos aceptados y la evidencia manual**: cambian el resultado sin cambiar la evidencia técnica.
- **Los tokens** de ingesta (laboratorio y CI) y de analista (personas).

## Fronteras de confianza

1. Sistemas de la empresa → carpeta de evidencia (exportaciones y recolectores en vivo).
2. Carpeta de evidencia → motor (`complianceflow run`).
3. Laboratorio o CI → API del panel, con token de ingesta.
4. Navegador → nginx → API del panel, con token de analista para escribir.

## Amenazas y controles

| STRIDE | Amenaza | Control | Prueba |
|---|---|---|---|
| **S**uplantación | Alguien sube una evaluación falsa "todo cumple" | Token de ingesta, comparado en tiempo constante | `test_runs_need_ingest_token_and_show_in_summary` |
| **S** | Alguien acepta un riesgo a nombre de otra persona | La identidad del analista sale del token, no del cuerpo | `test_risk_exceptions_are_limited_audited_and_feed_the_next_run` |
| **T**ampering | Se edita la evidencia después del reporte | Paquete con SHA-256 por archivo y del manifiesto; `complianceflow verify` | `test_evidence_pack_detects_tampering` |
| **T** | Un control del catálogo apunta a un requisito que no existe, o a una verificación que no existe | El catálogo se valida al cargar y no arranca si hay errores | `test_catalog_validation_rejects_unknown_requirements` |
| **T** | El catálogo lee archivos fuera de la carpeta de evidencia (`../../`) | Las rutas se resuelven y se rechazan si salen de la carpeta | `test_evidence_paths_cannot_escape_the_folder` |
| **R**epudio | "Yo no aprobé ese riesgo" | Cada aceptación, revocación y registro de evidencia manual guarda quién, cuándo y por qué | prueba de la API |
| **I**nformación | El reporte expone datos personales de la evidencia | Las verificaciones solo devuelven identificadores (usuario, id de cliente, nombre de base), no datos personales | revisión del código de `checks.py` |
| **D**enegación | Una evaluación enorme llena la base | Tamaño acotado por el catálogo (detalles por verificación limitados a 50) | diseño |
| **E**levación | Un riesgo aceptado "para siempre" esconde una brecha | Vencimiento obligatorio de máximo 180 días; vencido, la brecha vuelve a aparecer | prueba de la API y prueba de mutación |
| **E** | Falta un archivo de evidencia y el control sale "cumple" | Falla cerrada: falta o forma inesperada = `error` | `test_missing_or_malformed_evidence_is_an_error_not_a_pass` y métricas |

## Riesgos aceptados

- **La evidencia es tan buena como su fuente.** Si la exportación del proveedor de identidad miente, el motor también.
  Los recolectores en vivo (como el de cabeceras HTTP) reducen este riesgo; el resto del laboratorio usa exportaciones.
- **La evidencia manual se registra con su huella, pero el archivo no se guarda** en el panel: el auditor debe pedirlo y
  comparar la huella.
- **Cualquier analista puede aceptar riesgos.** En una empresa real debería aprobarlo alguien distinto de quien lo pide
  (separación de funciones).
- El panel lee sin autenticación (solo se publica en `127.0.0.1`), igual que el resto del portafolio.
