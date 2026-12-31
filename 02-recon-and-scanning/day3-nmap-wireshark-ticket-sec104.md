# Día 3 — Reconocimiento con Nmap, Análisis en Wireshark y Defensa con UFW

## 1. Resumen Ejecutivo (Ticket #SEC-104)
Se auditó de forma autorizada la subred interna `10.10.10.0/24`, identificando un activo expuesto (`10.10.10.20`). El riesgo crítico principal es la presencia de una aplicación intencionalmente vulnerable (DVWA v1.10 en modo desarrollo) accesible en red, acompañada de tráfico HTTP sin cifrar y software web desactualizado (Apache 2.4.25). Acción inmediata prioritaria: aislar o dar de baja DVWA.

## 2. Metodología y Evidencias
- Estrategia Nmap en 2 fases: descubrimiento (`-sn`), mapeo total TCP (`-sS -p- --open -T4`) y enumeración dirigida (`-sC -sV -oA`).
- Verificación de paquetes en Wireshark (diferencia visual entre `-sS`, `-sT` y `-sU` con `ICMP Port Unreachable`).
- Archivos de soporte (entorno aislado): `hosts_activos.nmap`, `enum-ubuntu.{nmap,gnmap,xml}`, `post_ufw.nmap`, `escaneo_nmap_dia3.pcapng`.

## 3. Inventario Técnico (`10.10.10.20` | MAC: `08:00:27:F2:E8:CC`)

| Puerto | Estado | Servicio / Detección Nmap | Software / Versión | Observaciones |
| :--- | :--- | :--- | :--- | :--- |
| `22/tcp` | `open` | `ssh` | OpenSSH `9.6p1` (`Ubuntu 3ubuntu13.20`) | Protocolo SSH 2.0; llaves ECDSA/ED25519 |
| `80/tcp` | `open` | `http` | Apache httpd `2.4.58` (Ubuntu) | Expone versión en cabecera `Server`; página default |
| `8080/tcp` | `open` | `http` | Apache httpd `2.4.25` (Debian) / DVWA v1.10 | Posible contenedor Docker; `PHPSESSID` sin `HttpOnly` |
| `10050/tcp` | `open` | `tcpwrapped` | No confirmado por Nmap | Acepta saludo TCP y cierra de inmediato (filtro por IP) |
| `10051/tcp` | `open` | `ssl/zabbix-trapper?` | Sin confirmar (banner no reconocido) | Servicio TLS probable; requiere validación manual |

## 4. Hallazgos Principales y Remediación

| Severidad | Hallazgo | Recomendación |
| :--- | :--- | :--- |
| **Crítica** | Aplicación vulnerable DVWA v1.10 (Development) expuesta en `:8080` y cookie `PHPSESSID` sin bandera `HttpOnly` | Retirar o aislar DVWA fuera de la red corporativa y habilitar `HttpOnly` + `Secure` en cookies de sesión |
| **Alta** | Apache httpd `2.4.25` (Debian) obsoleto en `:8080` y fuga de versión en cabeceras `Server` | Actualizar/reemplazar la imagen del contenedor y ocultar versiones (`ServerTokens Prod`, `ServerSignature Off`) |
| **Media** | Servicios web (`80`, `8080`) operando sobre HTTP sin cifrado | Implementar HTTPS (TLS 1.2/1.3) con certificados válidos y redirigir tráfico HTTP hacia HTTPS |

## 5. Control Defensivo Blue Team (`ufw`)
- Activación de `ufw` (`deny incoming`), permitiendo `22/tcp` exclusivamente desde `10.10.10.10`.
````
server@server:~$ sudo ufw default deny incoming
Default incoming policy changed to 'deny'
(be sure to update your rules accordingly)
server@server:~$ 
server@server:~$ sudo ufw default allow outgoing
Default outgoing policy changed to 'allow'
(be sure to update your rules accordingly)
server@server:~$ 
server@server:~$ sudo ufw allow from 10.10.10.10 to any port 22 proto tcp
Rules updated
server@server:~$ 
server@server:~$ sudo ufw logging low
Logging enabled

````
- Resultado post-firewall: puertos nativos (`80`, `10050`, `10051`) pasaron a `filtered` con eventos `[UFW BLOCK]` visibles en `journalctl -k`.
````
server@server:~$ sudo ufw status numbered 
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 514/udp                    ALLOW IN    Anywhere                  
[ 2] 161/udp                    ALLOW IN    Anywhere                  
[ 3] 162/udp                    ALLOW IN    Anywhere                  
[ 4] 22/tcp                     ALLOW IN    10.10.10.10               
[ 5] 514/udp (v6)               ALLOW IN    Anywhere (v6)             
[ 6] 161/udp (v6)               ALLOW IN    Anywhere (v6)             
[ 7] 162/udp (v6)               ALLOW IN    Anywhere (v6)
````

- Lección operativa: comprobar el comportamiento de bypass entre Docker (`iptables`) y `ufw` en puertos publicados como `8080/tcp`.
````
*Puerto 8080 accesible desde fuera pero los demas puertos quedan filtrados.
┌──(kali㉿linux)-[~]
└─$ sudo nmap -sS -n -Pn -p 22,80,8080,10050,10051 10.10.10.20
[sudo] contraseña para kali: 
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-29 22:10 -0600
Nmap scan report for 10.10.10.20
Host is up (0.0036s latency).

PORT      STATE    SERVICE
22/tcp    open     ssh
80/tcp    filtered http
8080/tcp  open     http-proxy
10050/tcp filtered zabbix-agent
10051/tcp filtered zabbix-trapper
MAC Address: 08:00:27:F2:E8:CC (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.18 seconds
````
````
Respuesta 200 OK con curl
┌──(kali㉿linux)-[~]
└─$ curl -I http://10.10.10.20:8080/login.php
HTTP/1.1 200 OK
Date: Wed, 30 Dec 2026 04:29:06 GMT
Server: Apache/2.4.25 (Debian)
Set-Cookie: PHPSESSID=9tavnlq645cec2ck97sgf4vi44; path=/
Expires: Tue, 23 Jun 2009 12:00:00 GMT
Cache-Control: no-cache, must-revalidate
Pragma: no-cache
Set-Cookie: PHPSESSID=9tavnlq645cec2ck97sgf4vi44; path=/
Set-Cookie: security=low
Content-Type: text/html;charset=utf-8
````
````
Reglas de iptables inyectadas por Docker
server@server:~$ sudo iptables -t nat -L DOCKER -n -v
Chain DOCKER (2 references)
 pkts bytes target     prot opt in     out     source               destination         
    2   104 DNAT       6    --  !docker0 *       0.0.0.0/0            10.10.10.20          tcp dpt:8080 to:172.17.0.2:80
server@server:~$ 
server@server:~$ sudo iptables -L DOCKER -n -v
Chain DOCKER (1 references)
 pkts bytes target     prot opt in     out     source               destination         
    2   104 ACCEPT     6    --  !docker0 docker0  0.0.0.0/0            172.17.0.2           tcp dpt:80
    0     0 DROP       0    --  !docker0 docker0  0.0.0.0/0            0.0.0.0/0           
````
