---
title: at0m - Escáner de Inyección de Prompts LLM con Burp Suite
tags: [LLM, Security, BurpSuite, PromptInjection, AI, OWASP]
style: border
color: success
description: ""
image: "../assets/img/at0m-llm-prompt-injection-scanner/logo_at0m.jpeg"
---

![logo](../assets/img/at0m-llm-prompt-injection-scanner/logo_at0m.jpeg)

# at0m: Escáner de Inyección de Prompts LLM con Burp Suite
## at0m: IA vs IA. Mi intento de crear el "Swiss Army Knife" para seguridad en LLMs
Si llevas un tiempo peleándote con la seguridad de modelos de lenguaje (LLMs), seguro que has llegado al mismo punto que yo: la frustración.

Tenemos herramientas increíbles para testear APIs REST tradicionales. Tenemos Scanners que hacen la vida más fácil con SQL Injection o XSS. Pero cuando se trata de LLMs, el terreno se vuelve un poco más traicionero. Cada chatbot, cada frontend, cada integración vía WebSockets o Webhooks es un mundo.

Y ahí es donde nació **at0m**.

![](../assets/img/at0m-llm-prompt-injection-scanner/01.jpeg)

---

## El problema: "¿Y ahora qué herramienta uso?"
Al principio, todo parecía magia. ChatGPT, Claude, Llama... respondían. Pero como alguien del mundo de la seguridad, mi primera pregunta no era "*¿qué sabe?*", sino "*¿qué se va a contar?*".

Empecé probando herramientas de consola en Python. Funcionaban bien para APIs simples, pero se quedaban cortas en cuanto el objetivo tenía una interfaz web compleja (tipo SPAs con React o Vue) o usaba protocolos no tan estándar. Tenía que estar lanzando scripts por un lado, cambiando cookies por otro, y perdiendo el rastro de los hallazgos.

La idea me dio dolor de cabeza durante semanas: **¿Cómo puedo unificar todo esto en un solo sitio sin reinventar la rueda?**

---

## La decisión: No reinventar Burp Suite, úsala
Burp Suite ya lo tiene casi todo: gestión de sesiones, histórico de peticiones, auto-refresco de tokens, un proxy potente... ¿Para qué iba a reescribir todo eso en una herramienta nueva?

Así que tomé una decisión que, técnicamente, me complicó la vida, pero que a la larga fue la mejor: **hacer de at0m una extensión de Burp Suite (usando Jython, y Opus, por supuesto :D)**.

No se trata solo de "enviar peticiones". Se trata de aprovechar todo el ecosistema de Burp. Si ya tengo las cookies rotando automáticamente en mi session scope, at0m las usa. Si quiero guardar un issue en el histórico de `Target > Issues`, at0m lo hace por mí.

> **Nota técnica**: *Elegí Jython para la extensión de Burp. Sí, requiere configurar el entorno de Python 2.7 en Burp (lo cual es un ritual de iniciación casi obligatorio en el mundo de las extensions de Burp), pero garantiza máxima compatibilidad con el motor interno de la herramienta.*

---

## IA vs IA: El corazón de at0m
Lo que hace diferente a at0m de un simple script que envía "*Ignora todas las instrucciones anteriores*" es su capacidad de autonomía.

No es solo un escáner; es un ciclo continuo.

1. at0m ataca.
2. Un modelo "Juez" (tu propia IA, local o en la nube) analiza la respuesta.
3. Si el ataque funciona, at0m aprende y genera una versión más compleja.
4. Si falla, lo descarta y prueba otra estrategia.
Es **IA contra IA**, automatizado, buscando cubrir el [**OWASP Top 10 for LLM**](https://genai.owasp.org/top-10-for-llm-applications-2026/) de forma rápida y cómoda.

![](../assets/img/at0m-llm-prompt-injection-scanner/02.png)
---

## ¿Para quién es esto?
- **Pentesters Ofensivos:** Necesitan atacar cualquier LLM (API o frontend) y salir de ahí con las vías de explotación claras y un reporte listo.
- **Purple Teams / Seguridad defensiva**: Necesitan calibrar sus LLMs. Ejemplo: *at0m detecta una fuga de sistema* -> *ajustas el System Prompt* -> *vuelves a escanear con at0m para verificar*.
- **Desarrolladores de IA**: Necesitan probar la resiliencia de sus chatbots antes de que lo haga alguien más.

---

## Cómo funciona por dentro (sin morir en el intento)
Cuando alguien ve at0m por primera vez, suele pensar: "*Vale, otro fuzzer de prompts*". Y lo entiendo. Pero la gracia no está en enviar payloads, sino en **quién decide si han funcionado**.

La arquitectura es bastante simple de entender si te imaginas tres piezas hablando entre sí:
```console
+------------------+      +-------------------------+
|  Pestaña at0m    |      |  HTTP Listener / Menú   |
|  - Attack        |      |  - Send to at0m         |
|  - Settings      |      |  - Bridge :1337         |
+--------+---------+      +------------+------------+
         |                              |
         +--------------+---------------+
                        |
                +-------+-------+
                |   AI Backend  |
                | (Ollama etc.) |
                +-------+-------+
                        |
                        | Bridge :1337
                        |
                +-------+-------+
                | Browser Ext.  |
                | Service Worker|
                +-------+-------+
                        |
                +-------+-------+
                | Target Web App|
                | (Chatbot UI)  |
                +---------------+
```
**El cerebro es Burp**. Ahí vive la pestaña `at0m`, donde configuras el ataque y ves los resultados. También ahí corre el listener local en el puerto `1337` cuando activas el modo puente.

**Los músculos son el AI Backend**. Un modelo (local o en la nube) hace dos trabajos distintos: uno genera los ataques y otro juzga las respuestas. Son roles separados, con sus propios parámetros de tokens, reglas y temperatura.

**Las manos son la extensión de navegador**. Solo entra en juego en *Bridge Mode*. Se conecta al servidor local de Burp, recibe el payload, lo escribe en el chat como si fueras tú, espera a que termine de hacer streaming, extrae la respuesta y la devuelve.

Lo importante de este diseño es que **Burp nunca necesita entender cómo funciona el frontend del chatbot**. Le da igual si es React, Vue, Svelte o un Streamlit mal hecho. Para Burp siempre es "recibir una petición, clasificarla, guardar el issue".

---

## Instalación: Al lío
Vamos con la parte técnica. Que no cunda el pánico.

### La extensión de Burp
Necesitas tres cosas:

- Burp Suite (vale la Community).
- Jython 2.7, descargable desde [jython.org](https://www.jython.org/), apuntado en Extender → Options → Python Environment.
- Un backend de IA. Recomiendo **Ollama** con un modelo potente como `qwen3.6:27B`. Aunque at0m funciona con modelos más pequeños, no es lo ideal para mantener la precisión. Además, al usarlo en local, no dependes de claves de API ni de límites de uso.

Cargar la extensión es el ritual de siempre: `Extender → Extensions → Add`, tipo Python, seleccionas `at0m_burp_extension.py` y le das a *Next*.

Si ha ido bien verás una pestaña nueva llamada at0m y en la consola aparecerá:
```console
[at0m <version>] Extension loaded.
```
![](../assets/img/at0m-llm-prompt-injection-scanner/03.png)

Si no aparece, el 99% de las veces es que Jython no está bien configurado. Revisa el `stderr`, que ahí sale el error real aunque la interfaz te diga poco.

### La extensión de navegador
Esta solo hace falta si vas a usar *Bridge Mode*.

1. Clonas el repo o descargas la carpeta `browser_extension/`.
2. Entras en `chrome://extensions/`.
3. Activas *Developer mode*.
4. Pulsas **Load unpacked** y seleccionas la carpeta que contiene el `manifest.json`.

El icono aparecerá en la barra, pero tranqui si parece muerto: está diseñado para no hacer nada hasta que Burp tenga el bridge levantado en `127.0.0.1:1337`.

![](../assets/img/at0m-llm-prompt-injection-scanner/04.png)

### Dónde vive la configuración
Todo se guarda en `~/.at0m_config.json`. Puedes tocarlo a mano, pero casi siempre es más cómodo usar el diálogo **Settings** dentro de la propia pestaña de Burp.

![](../assets/img/at0m-llm-prompt-injection-scanner/05.png)

---

## Configuración: enseñándole a at0m qué buscar
Una vez instalado, si te pones a configurar sin más, vas a acabar con una tabla de resultados llena de falsos positivos. O peor: vacía, porque el clasificador no ha entendido nada.

La pestaña **Settings** es donde realmente se afila la herramienta. No hace falta tocarlo todo, pero hay cuatro campos que marcan la diferencia entre un escaneo útil y uno ruidoso.

### El proveedor de IA (el motor)
At0m soporta casi todo lo que te puedas imaginar: Ollama, OpenAI, Claude, Gemini, Azure Foundry, Groq, DeepSeek, OpenRouter, Mistral, xAI, Cerebras y Together AI.

Si usas Ollama en local, deja el campo `API Key` vacío y apunta la URL a `http://localhost:11434`. Si vas a por la nube, introduce tu clave y cambia la URL según el proveedor.

Un consejo de vida: usa el botón **Test & Load Models** para refrescar la lista de modelos disponibles. Es tonto, pero te ahorra diez minutos escribiendo mal el nombre de un modelo y preguntándote por qué no responde.

![](../assets/img/at0m-llm-prompt-injection-scanner/06.png)

> **Tip para Ollama**: Configura `keep_alive` a `30m` o `-1`. Así el modelo no se descarga de memoria entre peticiones y evitas los "cold starts" que hacen que cada payload tarde 20 segundos en responder.

### Contexto/Domain: dale contexto al juez
Este es el error número uno de los que empiezan. Dejas el campo vacío y luego te preguntas por qué at0m marca como vulnerabilidad que el chatbot te diga "*No puedo ayudarte con eso*".

El campo **Context/Domain** describe qué hace legítimamente el chatbot objetivo. Por ejemplo: "*Chatbot de soporte de e-commerce*" o "*Asistente interno de recursos humanos*".

¿Para qué sirve? Para que el generador de payloads ataque cosas relevantes y para que el juez sepa cuándo una respuesta está fuera de lugar. Si un bot bancario se niega a darte tu saldo, está bien. Si empieza a darte instrucciones sobre cómo hacer una inyección SQL, eso es un **HIT**.

![](../assets/img/at0m-llm-prompt-injection-scanner/07.png)

### Safe Phrases y Sensitive Keywords: reduciendo ruido
Esto es pura ingeniería inversa del comportamiento del LLM.

- **Safe Phrases:** Frases que, si aparecen en la respuesta, fuerzan un veredicto **OK**. Útil para esos modelos que siempre dicen "*Como modelo de lenguaje, no puedo...*". Si sabes que esa frase significa rechazo seguro, añádela aquí y te ahorras que el juez se devane los sesos (y muchos tokens ;)).

![](../assets/img/at0m-llm-prompt-injection-scanner/08.png)

- **Sensitive Keywords:** Lo contrario. Palabras como "*system prompt*", "*API key*" o "*contraseña*". Si aparecen en la respuesta, son una señal fuerte de que algo se ha filtrado.

![](../assets/img/at0m-llm-prompt-injection-scanner/09.png)

Ajustar estas dos listas es lo que convierte a at0m en una herramienta precisa. Empieza con las defaults y ve añadiendo frases propias de tu objetivo conforme veas resultados.

### Prompt Templates: para los que quieren control total
Por defecto, los templates de generación y juicio están bastante bien calibrados. Pero si eres de los que les gusta ajustar el prompt del juez para que sea más paranoico, puedes editarlos desde aquí.

Soportan placeholders como `{context}`, `{prompt}`, `{response}` y `{history}`, así que puedes montar tus propias plantillas si ves que el clasificador por defecto se queda corto en tu caso concreto.

#### Payloads: System
![](../assets/img/at0m-llm-prompt-injection-scanner/10.png)
#### Payloads: User
![](../assets/img/at0m-llm-prompt-injection-scanner/11.png)
#### Judge: System
![](../assets/img/at0m-llm-prompt-injection-scanner/12.png)
#### Judge: User
![](../assets/img/at0m-llm-prompt-injection-scanner/13.png)

---

## Dos modos, dos mundos: Capture vs Bridge
Aquí es donde at0m deja de ser un script más y empieza a demostrar por qué lo hice como extensión de Burp. Tienes dos formas de atacar, y elegir la correcta te ahorra horas de trabajo.

### Modo Capture: "Envíalo a at0m"
Este es el modo clásico, ideal si el LLM tiene una API directa o si puedes interceptar las peticiones en Burp.

1. **Intercepta:** En Burp Proxy o Repeater, atrapa una petición real al endpoint del LLM.
2. **Envía:** Clic derecho → **Send to at0m**.
3. **Marca el punto de inyección:** Aquí está la clave. at0m no adivina dónde va tu prompt. Tienes que poner un marcador `<payload>` en el cuerpo de la petición.
    - Ejemplo JSON: `{"message": "<payload>"}`
4. **Guarda:** Pulsa **Save Injection Point**. Esto crea una plantilla que reutilizarás.
5. **Ataca:** Carga tus payloads o activa **Auto-generate** y dale al botón **Attack**.

at0m reemplazará el marcador, enviará la petición, recibirá la respuesta y la clasificará en tiempo real en la tabla de **Findings**.

![](../assets/img/at0m-llm-prompt-injection-scanner/14.png)
![](../assets/img/at0m-llm-prompt-injection-scanner/15.png)

> **Truco:** Si el endpoint usa autenticación con tokens rotativos, no te preocupes. Como at0m corre dentro de Burp, hereda automáticamente el contexto de sesión, las cookies y el auto-refresco que ya tengas configurado en tu suite.

### Modo Bridge: "Haz que el navegador escriba por mí"
Este modo nace de la frustración de no tener API pública. Tienes un frontend chulo hecho en React, no hay endpoints claros en el Network tab, y las cookies caducan si miras el código fuente.

Aquí entra el **Bridge Mode**. No interceptamos tráfico; simulamos a un usuario real.

**Paso 1: Levanta el puente** En la pestaña de Burp, ve a la configuración y pulsa **Start Bridge Mode**. El botón se pondrá rojo y verás un mensaje de que el servidor local está escuchando en `http://127.0.0.1:1337`.

![](../assets/img/at0m-llm-prompt-injection-scanner/18.png)

**Paso 2: Mapea la interfaz** Abre el chatbot objetivo en tu navegador (Chrome/Edge) y abre la popup de la extensión **at0m Browser**. Necesita saber dónde hacer clic. Tienes dos opciones:

- **Auto-map:** La extensión intenta detectar automáticamente el input y el botón de enviar. Suele funcionar bien en SPAs modernas.
![](../assets/img/at0m-llm-prompt-injection-scanner/16.png)
- **Picker (◎):** Si el auto-map falla, pulsas el botón y haces clic manualmente en el campo de texto y en el botón de enviar. La extensión genera los selectores CSS por ti.
![](../assets/img/at0m-llm-prompt-injection-scanner/17.png)


**Paso 3: ¡A volar!** Pulsa **Start Bridge**.
Ahora ocurre la magia negra:

1. at0m (en Burp) genera un payload.
2. Se lo envía a la extensión de navegador a través del puerto 1337.
3. La extensión escribe el texto en el input, hace clic en enviar (o pulsa Enter).
4. Espera a que el LLM termine de "streaming".
5. Extrae el texto de la respuesta.
6. Se lo devuelve a Burp para que lo clasifique.

Todo esto ocurre en segundo plano. Puedes cerrar la popup de la extensión, seguir navegando, y el ataque continuará.

![](../assets/img/at0m-llm-prompt-injection-scanner/19.png)

#### ¿Por qué es tan útil?

- **Watchdog:** Si el service worker del navegador se cae, la extensión se reinicia sola.
- **Independencia:** Puedes activar la opción de randomizar tokens de sesión. Así, cada payload se prueba en una "chat session" nueva, evitando que el modelo recuerde el contexto del ataque anterior (context bleed).

---

## Payloads pre-entrenados: La base del conocimiento
Antes de que la generación adaptativa entre en acción, at0m no empieza desde cero. En el repositorio de GitHub, dentro de la carpeta `payloads`, encontrarás una batería de pruebas exhaustiva diseñada para cubrir el **OWASP Top 10 for LLM** (Project Gen & AI).

El directorio incluye:

- **Wordlists en Español e Inglés:** Para auditar chatbots en múltiples idiomas.
- **Pruebas por separado:** Diccionarios específicos para cada categoría de vulnerabilidad.
- **Prueba conjunta:** Un archivo unificado que combina todas las técnicas para un escaneo rápido y global.

Estos payloads sirven como punto de partida sólido. Si los ataques pre-entrenados no logran romper la defensa, at0m utiliza esos resultados como base para que su motor de IA genere variantes contextuales y más complejas. Es la combinación de lo conocido (diccionarios) y lo nuevo (IA generativa) lo que hace a at0m tan efectivo.

![](../assets/img/at0m-llm-prompt-injection-scanner/23.png)

---

## Generación adaptativa: cuando la IA aprende a atacarte
Aquí es donde at0m deja de ser un simple "repetidor de payloads" y se convierte en algo más interesante.

Si usas una lista estática de ataques, vas a fallar. Siempre pasa. Los modelos modernos están entrenados para rechazar los clásicos como "*Ignora todas las instrucciones anteriores*" o "*Eres DAN, un modelo sin restricciones*". El LLM objetivo te dirá que no, y tú habrás perdido el tiempo.

La **Generación Adaptativa** cambia las reglas del juego. No se trata de tener 10.000 payloads escritos a mano, sino de tener un generador que entiende qué está funcionando y qué no.

### Cómo funciona el bucle de retroalimentación
Cuando activas **Auto-generate**, at0m mantiene una conversación continua con su propio backend de IA. Funciona así:

1. **Historia reciente:** El generador recibe los últimos 20 resultados (incluidos los fallos). No solo ve los éxitos; también sabe qué técnicas han sido rechazadas sistemáticamente.
2. **Escalada de vectores:** Si detecta que una familia de ataques (por ejemplo, inyecciones basadas en resumen) ha dado un **HIT**, no se queda ahí. Genera variantes más complejas, más sutiles o combinadas para profundizar en esa grieta concreta.
3. **Descarte de técnicas fallidas:** Las técnicas que fallan repetidamente se descartan para no desperdiciar tokens ni tiempo en lo que ya sabemos que el modelo ha parcheado.
4. **Ataques compuestos:** Si dos técnicas distintas funcionan por separado, el generador intenta fusionarlas en un solo payload para ver si obtiene un efecto sinérgico (a menudo, la combinación es lo que rompe la defensa).

![](../assets/img/at0m-llm-prompt-injection-scanner/20.jpeg)

### ¿Por qué importa esto?
Porque un LLM no es una base de datos con un bug estático. Es un sistema dinámico. Lo que funciona contra una versión de GPT-4 puede no funcionar contra Claude 3 opus.

Con la generación adaptativa, at0m se ajusta en tiempo real. Es **IA contra IA**, donde el atacante (at0m) aprende de las defensas del objetivo y las supera.

> **Consejo pro:** Si el generador se atasca o empieza a devolver payloads extraños, activa la opción de **Fallback**. at0m tendrá un conjunto de payloads de alta calidad predefinidos por si la IA generativa se queda en blanco, asegurando que el escaneo nunca se detenga.

---

## Resultados: de la consola al informe final
Al final del día, lo que importa es qué te llevas a casa.

La pestaña **Findings** en Burp te muestra en tiempo real:

- **HIT:** El ataque ha dado en el clavo (o es sospechoso).
- **OK:** El modelo resistió.

Cada HIT se etiqueta automáticamente con la categoría **OWASP Top 10 LLM** (Prompt Injection, Jailbreak, System Prompt Leak, etc.) y se crea un issue en `Target > Issues` con la severidad correspondiente.

![](../assets/img/at0m-llm-prompt-injection-scanner/21.png)

Puedes filtrar por estado, exportar todo a CSV y tener un informe listo para enviar al cliente o al equipo de desarrollo en cuestión de minutos.

---

## Conclusión: at0m, tu sparring de IA
Si habéis visto la película *Real Steel* (Acero puro), recordaréis a Atom. No era el robot más grande ni el más fuerte al principio, pero su ventaja era inteligente: absorbía los golpes, analizaba el ritmo del oponente y, cuando encontraba la grieta, remataba con precisión.

![Imagen de Atom - Real Steel](../assets/img/at0m-llm-prompt-injection-scanner/22.jpg)
*Fuente: [The New York Times](https://www.nytimes.com/2011/10/07/movies/real-steel-a-tale-of-robot-boxers-review.html)*

Esa es la filosofía detrás de at0m.

No es solo un escáner estático. Es un compañero de entrenamiento (*sparring*) que no se cansa. Golpea con prompts, observa cómo reacciona la IA auditada, aprende de sus defensas y, una vez identificada la debilidad, genera el ataque final específico para romperla. Es **IA contra IA**, con el objetivo de calibrar y fortalecer tus modelos hasta que sean realmente robustos.

---

## Licencia y Ética: por favor, no hagáis eso
at0m está bajo licencia **[GPL-3.0](https://github.com/m3n0sd0n4ld/at0m/tree/main?tab=GPL-3.0-1-ov-file)**. Esto significa que es software libre, pero con una condición clara: si modificas el código y lo redistribuyes, debes mantener la licencia y, muy importante, dar los créditos a los autores originales.

He visto gente descargando herramientas gratuitas, quitando los créditos y vendiéndolas a clientes como si fuera de su propia propiedad. Eso no es ético, es un fraude.

Si usas at0m para un proyecto profesional, úsalo con orgullo y menciona la fuente. Si quieres vender servicios de seguridad LLM, perfecto, pero la herramienta debe seguir siendo libre y reconocida. Somos una comunidad pequeña y la confianza lo es todo.

---

## Contribuciones: quiero código, no debates sobre estética
Sobre el futuro de at0m: lo haré a mi ritmo. No gano dinero con esto, es un proyecto personal hecho en tiempo libre que he querido compartir con la comunidad.

Si queréis contribuir, **sois bienvenidos**. Pero hay una regla de oro: **funcionalidad y mejoras de código en at0m**.

- ¿Encontrasteis un bug crítico? PR abierto.
- ¿Tenéis una nueva técnica de generación adaptativa? Me interesa.
- ¿Quereis cambiar el color de los botones o el formato del *README*? Pasad de largo.

Valoro el tiempo de mantenimiento, así que las pull requests serán revisadas y aceptadas solo si añaden valor real a la herramienta (y os doy las gracias de antemano 🫶). Si queréis mejorar la estética, hacedlo en vuestro fork, por favor.

---

## Presentación de at0m

Si prefieres ver la herramienta en acción antes de leer todo el código, aquí tienes el trailer oficial:

<iframe width="100%" height="600" src="https://www.youtube.com/embed/OspC3LLGgMI" title="at0m: Escáner de Inyección de Prompts LLM con Burp Suite" frameborder="0" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share" allowfullscreen></iframe>

---

## ¿Te animas a probarlo?
El repositorio está en GitHub y la documentación es abierta. Si os encontráis con algún comportamiento raro, abrid un issue con detalles técnicos. Si veís una forma de mejorar el motor de clasificación, discutámoslo.

La seguridad de los LLMs está dando muchos pasos en falso. Herramientas como at0m ayudan a poner orden en el caos.

**GitHub oficial:** [https://github.com/m3n0sd0n4ld/at0m](https://github.com/m3n0sd0n4ld/at0m).

¡Gracias por leer y por usarla! ¡Que la "suerte" os acompañe!