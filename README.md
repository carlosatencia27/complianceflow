# ComplianceFlow

[![CI](https://github.com/carlosatencia27/complianceflow/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/complianceflow/actions/workflows/ci.yml)

**Cumplimiento como código para ISO 27001:2022, NIST CSF 2.0 y la Ley 1581 de 2012 (Colombia): cada control interno
se conecta con evidencia técnica que se verifica sola, y el reporte para auditoría sale con un clic y con la huella
de toda la evidencia.** Laboratorio con **Acme Andina** (empresa ficticia) y evidencia sintética.

![Panel de ComplianceFlow](docs/panel.png)

> Proyecto de portafolio. La correspondencia entre marcos y controles la hice yo para el laboratorio: **no es asesoría
> legal ni una certificación.** Ver [SECURITY.md](SECURITY.md).

## El problema

Prepararse para una auditoría de ISO 27001 o demostrar cumplimiento de la Ley 1581 suele ser así: semanas antes, alguien
pide capturas de pantalla a cada área, las pega en hojas de cálculo y arma un informe que es cierto ese día y deja de
serlo al siguiente. Nadie se entera de que un exempleado conservó su cuenta, de que una copia de respaldo dejó de correr
o de que un reclamo de un titular se respondió fuera de plazo, hasta que ya es un hallazgo.

ComplianceFlow cambia la pregunta "¿cumplimos?" por **evidencia que se revisa sola**:

1. **Un catálogo** dice qué control interno cubre qué requisito de cada marco (un mismo control sirve para varios
   marcos).
2. **Cada control tiene verificaciones automáticas** sobre evidencia técnica real: la exportación del proveedor de
   identidad, la configuración de la nube y de la base de datos, las cabeceras de la tienda (recogidas en vivo), las
   copias de respaldo, el reporte de Trivy, la protección de ramas, el inventario de bases de datos personales, las
   autorizaciones de los titulares, las consultas y reclamos, las transferencias internacionales y los incidentes.
3. **El reporte** (Markdown, HTML y JSON) muestra el estado por requisito de cada marco y lleva un paquete con la huella
   SHA-256 de cada archivo de evidencia.

## Probarlo en 1 comando

Necesitas Docker.

```bash
docker compose up --build -d --wait db api web acme-web-bien acme-web-brechas
docker compose run --build --rm lab
```

1. Abre <http://localhost:8086> (cada panel del portafolio usa su propio puerto: SecureFlow 8080, VulnTrack 8081,
   AccessFlow 8082, SentinelSOC 8083, APIShield 8084, LLMGuard 8085 y ComplianceFlow 8086).
2. El laboratorio genera la evidencia de **dos ambientes** de Acme Andina, uno al día y otro con **22 brechas
   sembradas**, recoge en vivo las cabeceras de dos tiendas web y evalúa los dos. Termina con
   `laboratorio: todo dio lo esperado`.
3. Para aceptar un riesgo o registrar evidencia manual necesitas un token de analista:
   `docker compose exec api cat /run/lab-secrets/analysts`. Los cambios se aplican en la siguiente evaluación
   (`docker compose run --rm lab`).
4. Para apagar y borrar todo: `docker compose down -v`.

Sin Docker:

```bash
pip install -e .                                       # desde la carpeta del repositorio
complianceflow lab --out lab-out                       # genera los dos ambientes
complianceflow run --evidence lab-out/con-brechas --out reporte
complianceflow verify reporte                          # ¿alguien cambió la evidencia?
complianceflow catalog                                 # qué control cubre cada requisito
```

## Arquitectura

```mermaid
flowchart LR
  subgraph Sistemas de Acme Andina
    IDP[Proveedor de identidad] & NUBE[Nube y bases de datos] & CI[Repositorios y Trivy] & PRIV[Inventario, autorizaciones,<br/>consultas y reclamos] & WEB[Tienda web]
  end
  IDP & NUBE & CI & PRIV -->|exportaciones| EV[(Carpeta de evidencia)]
  WEB -->|recolector en vivo| EV
  CAT[[catalog/: marcos, controles,<br/>festivos, países adecuados]] --> M[Motor]
  EV --> M
  M --> R[Reporte .md/.html/.json<br/>+ paquete con SHA-256]
  M -->|token de ingesta| A[API del panel]
  A --> DB[(PostgreSQL)]
  W[Panel React :8086] --> A
  A -->|riesgos aceptados y evidencia manual| M
```

- **`catalog/`** tiene los requisitos de cada marco que se cubren, los 18 controles internos con sus 22 verificaciones,
  los festivos de Colombia (para contar días hábiles) y la lista de países con nivel adecuado.
- **`src/complianceflow/checks.py`** tiene las verificaciones.
- **`src/complianceflow/engine.py`** es el motor.
- **`src/complianceflow/report.py`** arma el reporte y el paquete de evidencia.
- **`src/complianceflow/lab.py`** genera la evidencia sintética y las 22 brechas.
- **`backend/complianceflow_api/`** es la API del panel.

## Qué verifica

| Control | Verificación automática | ISO 27001 | NIST CSF 2.0 | Ley 1581 / Decreto 1377 |
|---|---|---|---|---|
| IAM-01, IAM-02 | MFA en cuentas administrativas y en todas las activas | A.8.2, A.8.5 | PR.AA-03 | Art. 17 d |
| IAM-03 | Exempleados sin cuenta activa; cuentas sin uso > 90 días deshabilitadas | A.5.18 | PR.AA-01 | Art. 17 d |
| IAM-04 | Revisión de accesos < 90 días que cubre a todos los administradores | A.5.15, A.5.18, A.8.2 | PR.AA-05 | |
| DAT-01, DAT-02 | Almacenamiento cifrado y no público; bases con TLS ≥ 1.2 y SCRAM | A.8.24, A.5.34 | PR.DS-01, PR.DS-02 | Art. 4 g, 17 d |
| WEB-01 | Cabeceras de la tienda (HSTS, CSP, nosniff, sin versión), **recogidas en vivo** | A.8.9, A.8.24 | PR.PS-01, PR.DS-02 | |
| BCK-01 | Copia exitosa < 26 h y restauración probada < 90 días | A.8.13 | PR.DS-11 | Art. 17 d |
| VUL-01 | Sin críticas (15 días) ni altas (30 días) con arreglo vencidas, desde Trivy | A.8.8 | ID.RA-01 | |
| LOG-01 | Todos los sistemas envían logs y los conservan ≥ 180 días | A.8.15 | PR.PS-04 | |
| DEV-01 | Ramas protegidas con revisión y escaneo de seguridad en CI | A.8.25, A.8.32 | PR.PS-06 | |
| PRIV-01 | Bases con datos personales inscritas en el RNBD y actualizadas este año | A.5.34 | GV.OC-03 | Art. 25 |
| PRIV-02 | Cada cliente tiene autorización registrada (fecha, canal, finalidad) | A.5.34 | | Art. 9 |
| PRIV-03 | Consultas en ≤ 10 y reclamos en ≤ 15 **días hábiles** (sin fines de semana ni festivos) | | | Art. 8, 14, 15 |
| PRIV-04 | Ninguna base guarda datos más allá de su plazo de conservación | A.8.10 | | Art. 8, D. 1377 art. 11 |
| PRIV-05 | Transferencias solo a países con nivel adecuado o con excepción documentada | | | Art. 26 |
| IR-01 | Simulacro del plan < 1 año; incidentes con datos personales reportados a la SIC en ≤ 15 días hábiles | A.5.24 | RS.MA-01 | Art. 17 n |
| AWR-01 | (manual) certificados de formación anual, registrados con su huella | A.6.3 | PR.AT-01 | |

Estados posibles: **cumple**, **no cumple**, **sin evidencia válida** (falta el archivo o no tiene la forma esperada:
nunca se da por cumplido), **manual pendiente** y **riesgo aceptado** (con responsable, motivo y vencimiento de máximo
180 días). Un requisito toma el peor estado de sus controles.

## Métricas (pruebas automáticas)

`complianceflow metrics` mide el motor con el laboratorio y sale con error si algo no da. CI lo corre en cada cambio.

| Medida | Resultado |
|---|---|
| Ambiente al día: verificaciones que fallan (falsos positivos) | **0** de 22 |
| Ambiente con las 22 brechas: brechas detectadas (verdaderos positivos) | **22** de 22 |
| Brechas que se escaparon (falsos negativos) | **0** |
| Fallas que no correspondían a ninguna brecha | **0** |
| Cada brecha sola sobre el ambiente al día hace fallar solo lo suyo | **22** de 22 |
| Evidencia faltante o con otra forma da "sin evidencia" (nunca "cumple") | **7** de 7 verificaciones afectadas |

Además, `pytest` corre 35 pruebas, entre ellas:

- Una por cada brecha sola.
- Días hábiles con festivos de Colombia (el 7 de agosto y el lunes festivo de octubre no cuentan).
- Riesgos aceptados y evidencia manual: se aplican, vencen y quedan auditados.
- El paquete de evidencia detecta un archivo cambiado.
- El catálogo no puede leer fuera de la carpeta de evidencia ni apuntar a requisitos inexistentes.

Además verifiqué las pruebas a mano rompiendo el motor a propósito de tres formas: "sin evidencia = cumple", contar
días calendario en vez de hábiles, y aceptar riesgos sin vencimiento máximo. Cada vez fallaron pruebas (2, 26 y 1).

En el laboratorio en Docker, además, se acepta un riesgo y se registra un documento desde la API: en la siguiente
evaluación el ambiente al día pasa a 15 de 15 requisitos de ISO 27001 y el riesgo aceptado deja de contar como falla.

## Limitaciones y qué mejoraría

- **La evidencia del laboratorio es sintética**, y casi toda llega como archivos de exportación. Solo las cabeceras
  HTTP se recogen en vivo. El siguiente paso son recolectores para las APIs reales (Entra ID u Okta, AWS Config, GitHub,
  la propia base de datos).
- **Cubre una parte de cada marco**: 15 requisitos del Anexo A de ISO 27001, 13 subcategorías de NIST CSF 2.0 y 10
  obligaciones de la Ley 1581 y el Decreto 1377. Lo demás (políticas, contexto de la organización, gestión de riesgos)
  necesita evidencia manual o juicio de un auditor.
- **La correspondencia entre marcos la hice yo**, los títulos son resúmenes propios, y los festivos de 2026 y la lista
  de países adecuados hay que verificarlos con las fuentes oficiales antes de usarlos en un caso real.
- **Los umbrales son la política del laboratorio** (90 días, 26 horas…); cada empresa debe poner los suyos en el
  catálogo.
- **La evidencia manual guarda la huella, no el archivo**, y cualquier analista puede aceptar riesgos (no hay
  separación de funciones). Ver el [modelo de amenazas](docs/threat-model.md).

## Seguridad del propio proyecto

- [Modelo de amenazas STRIDE](docs/threat-model.md) y [política de seguridad](SECURITY.md).
- Sin secretos en el repositorio: los tokens se generan en un volumen de Docker.
- Falla cerrada, paquete de evidencia con huellas, y auditoría de cada riesgo aceptado.
- Contenedores sin root, nginx sin privilegios con CSP estricta, todo publicado solo en `127.0.0.1`.
- CI: pruebas en Python 3.11–3.13, métricas, compilación del panel, el laboratorio completo en Docker, y escaneo con
  Gitleaks, Semgrep y Trivy (las mismas imágenes fijadas que usa SecureFlow).

## Licencia

MIT

---

**Created By: Carlos Atencia**
