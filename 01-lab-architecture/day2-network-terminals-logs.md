# Día 2 — Análisis de Protocolos, Operación Multi-Terminal y Triaje Básico de Logs

## 1. Inspección TCP/IP y Puertos
- Auditoría de superficie expuesta en Ubuntu Server mediante `sudo ss -tulpn` (identificación de servicios locales en `127.0.0.1` vs. expuestos en `0.0.0.0` y `10.10.10.20:8080`).
```
server@server:~$ sudo ss -tulpn
Netid  State   Recv-Q  Send-Q     Local Address:Port      Peer Address:Port  Process                                                                      
udp    UNCONN  0       0             127.0.0.54:53             0.0.0.0:*      users:(("systemd-resolve",pid=580,fd=16))                                   
udp    UNCONN  0       0          127.0.0.53%lo:53             0.0.0.0:*      users:(("systemd-resolve",pid=580,fd=14))                                   
udp    UNCONN  0       0              127.0.0.1:161            0.0.0.0:*      users:(("snmpd",pid=840,fd=6))                                              
udp    UNCONN  0       0                  [::1]:161               [::]:*      users:(("snmpd",pid=840,fd=7))                                              
tcp    LISTEN  0       4096       127.0.0.53%lo:53             0.0.0.0:*      users:(("systemd-resolve",pid=580,fd=15))
tcp    LISTEN  0       80             127.0.0.1:3306           0.0.0.0:*      users:(("mariadbd",pid=929,fd=51))                                          
tcp    LISTEN  0       4096             0.0.0.0:22             0.0.0.0:*      users:(("sshd",pid=2160,fd=3),("systemd",pid=1,fd=96))                      
tcp    LISTEN  0       4096         10.10.10.20:8080           0.0.0.0:*      users:(("docker-proxy",pid=1691,fd=7))                                      
tcp    LISTEN  0       4096           127.0.0.1:44301          0.0.0.0:*      users:(("containerd",pid=753,fd=14))                                        
tcp    LISTEN  0       4096          127.0.0.54:53             0.0.0.0:*      users:(("systemd-resolve",pid=580,fd=17))   
````
- Captura con `tcpdump` del **TCP 3-Way Handshake** (`[S]`, `[S.]`, `[.]`) en puerto abierto (`8080`) frente a rechazo `RST-ACK` (`[R.]`) en puerto cerrado (`9999`).
- puerto 8080
````
server@server:~$ sudo tcpdump -i enp0s3 -nn -c 10 tcp port 8080
listening on enp0s3, link-type EN10MB (Ethernet), snapshot length 262144 bytes
16:22:16.062042 IP 10.10.10.10.35496 > 10.10.10.20.8080: Flags [S], seq 290020415, win 64240, options [mss 1460,sackOK,TS val 452004569 ecr 0,nop,wscale 9], length 0
16:22:16.062565 IP 10.10.10.20.8080 > 10.10.10.10.35496: Flags [S.], seq 1081800223, ack 290020416, win 65160, options [mss 1460,sackOK,TS val 4080520567 ecr 452004569,nop,wscale 7], length 0
16:22:16.063210 IP 10.10.10.10.35496 > 10.10.10.20.8080: Flags [.], ack 1, win 126, options [nop,nop,TS val 452004571 ecr 4080520567], length 0
16:22:16.063551 IP 10.10.10.10.35496 > 10.10.10.20.8080: Flags [F.], seq 1, ack 1, win 126, options [nop,nop,TS val 452004571 ecr 4080520567], length 0
````
- puerto 9999
````
server@server:~$ sudo tcpdump -i enp0s3 -nn -c 4 tcp port 9999
listening on enp0s3, link-type EN10MB (Ethernet), snapshot length 262144 bytes
16:25:56.011071 IP 10.10.10.10.56512 > 10.10.10.20.9999: Flags [S], seq 1432875213, win 64240, options [mss 1460,sackOK,TS val 3641462481 ecr 0,nop,wscale 9], length 0
16:25:56.011134 IP 10.10.10.20.9999 > 10.10.10.10.56512: Flags [R.], seq 0, ack 1432875214, win 0, length 0
````
## 2. Riesgo de Tráfico sin Cifrar (HTTP vs. HTTPS) y DNS
- Captura de petición `POST /login.php` en texto plano sobre HTTP (`tcpdump -A`), evidenciando exposición de credenciales sin TLS.
````
server@server:~$ sudo tcpdump -i enp0s3 -nn -A -s 0 tcp port 8080
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on enp0s3, link-type EN10MB (Ethernet), snapshot length 262144 bytes
POST /login.php HTTP/1.1
Host: 10.10.10.20:8080
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
Accept-Language: en-US,en;q=0.5
Accept-Encoding: gzip, deflate
Content-Type: application/x-www-form-urlencoded
Content-Length: 88
Origin: http://10.10.10.20:8080
Connection: keep-alive
Referer: http://10.10.10.20:8080/login.php
Cookie: PHPSESSID=89hb1elb9g0hb98larfv5a3895; security=low
Upgrade-Insecure-Requests: 1
Priority: u=0, i

username=admin&password=password&Login=Login&user_token=8873f9374afaf30aaab1b2235c8cbf6e
````
- Resolución local de nombres (`dvwa.lab.local`, `zabbix.lab.local`) mediante `/etc/hosts` y consulta DNS con `dig`.
- Resolucion local de los dos nombres
````                                                                             
┌──(kali㉿linux)-[~]
└─$ getent hosts zabbix.lab.local dvwa.lab.local
10.10.10.20     dvwa.lab.local zabbix.lab.local
10.10.10.20     dvwa.lab.local zabbix.lab.local
````
- pings
````
┌──(kali㉿linux)-[~]
└─$ ping -c 2 dvwa.lab.local
PING dvwa.lab.local (10.10.10.20) 56(84) bytes of data.
64 bytes from dvwa.lab.local (10.10.10.20): icmp_seq=1 ttl=64 time=0.770 ms
64 bytes from dvwa.lab.local (10.10.10.20): icmp_seq=2 ttl=64 time=0.546 ms
````
````
┌──(kali㉿linux)-[~]
└─$ ping -c 2 zabbix.lab.local
PING dvwa.lab.local (10.10.10.20) 56(84) bytes of data.
64 bytes from dvwa.lab.local (10.10.10.20): icmp_seq=1 ttl=64 time=0.892 ms
64 bytes from dvwa.lab.local (10.10.10.20): icmp_seq=2 ttl=64 time=0.676 ms
````
- consulta DNS con `dig`
````
server@server:~$ dig @127.0.0.53 localhost
; <<>> DiG 9.18.39-0ubuntu0.24.04.1-Ubuntu <<>> @127.0.0.53 localhost
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 25508
;; flags: qr aa rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 65494
;; QUESTION SECTION:
;localhost.                     IN      A

;; ANSWER SECTION:
localhost.              0       IN      A       127.0.0.1

;; Query time: 2 msec
;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)
;; WHEN: Fri Dec 04 16:36:22 UTC 2026
;; MSG SIZE  rcvd: 54
````
## 3. Operación Multi-Terminal y Correlación de Logs (Purple Team)
- Verificación de red, sockets e integridad (`sha256sum` en Linux / `Get-FileHash` en PowerShell).
- Verificacion de red
````                                                                  
┌──(kali㉿linux)-[~]
└─$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128 
eth0             UP             10.10.10.10/24 fe80::f66f:20ab:b1c3:2bfd/64 
eth1             DOWN 
````
````
server@server:~$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128 
enp0s3           UP             10.10.10.20/24 fe80::a00:27ff:fef2:e8cc/64 
enp0s8           DOWN           fe80::a00:27ff:fe74:5ef2/64 
docker0          UP             172.17.0.1/16 fe80::2896:b3ff:fe6a:c4a0/64 
veth698dabf@if2  UP             fe80::acda:aaff:fe5b:7d9c/64 

````
- sockets
````
No hay puertos TCP/UDP en escucha
┌──(kali㉿linux)-[~]
└─$ sudo ss -tulpn                                    
[sudo] contraseña para kali: 
Netid State  Recv-Q  Send-Q   Local Address:Port   Peer Address:Port Process 
````
````
server@server:~$ sudo ss -tulpn | grep LISTEN
[sudo] password for server: 
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=580,fd=15))
tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=2160,fd=3),("systemd",pid=1,fd=96))
tcp   LISTEN 0      4096     10.10.10.20:8080       0.0.0.0:*    users:(("docker-proxy",pid=1691,fd=7))
tcp   LISTEN 0      4096       127.0.0.1:44301      0.0.0.0:*    users:(("containerd",pid=753,fd=14)) 
````
- integridad
````
┌──(kali㉿linux)-[~]
└─$ cat evidencia.txt 
Evidencia_Incidente_001                                                                   
┌──(kali㉿linux)-[~]
└─$ sha256sum evidencia.txt 
fe29823e796074c527abdebcb42de3de0e6e0186474096ecc7a9a0daef8520e7  evidencia.txt

MODIFICACION DEL DOCUMENTO

┌──(kali㉿linux)-[~]
└─$ cat evidencia.txt
Evidencia_Incidente_002
┌──(kali㉿linux)-[~]
└─$ sha256sum evidencia.txt
9386d8009ca20bdc6c86cb65747b68b930c1e8b9f9d8495b0ef5185ef0b404d1  evidencia.txt

````
````
WINDOWS

PS C:\WINDOWS\system32> "Evidencia_Incidente_001" | Out-File $env:TEMP\evidencia.txt
PS C:\WINDOWS\system32> Get-FileHash $env:TEMP\evidencia.txt -Algorithm SHA256

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          DEDEFE33805140413BD4E78A89D19C398514399522D2089B75F732EC05C0BA76       C:\Users\*****~1\AppData\Loc

PS C:\WINDOWS\system32> Remove-Item $env:TEMP\evidencia.txt
````
- Simulación y detección de intentos de acceso SSH no autorizados en `/var/log/auth.log` y enumeración web (`404` con User-Agent `curl`) en los logs internos del contenedor Docker.
- Intento de coneccion SSH.
````
Maquina atacante
┌──(kali㉿linux)-[~]
└─$ ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no soporte_falso@10.10.10.20
soporte_falso@10.10.10.20's password: 
Permission denied, please try again.
soporte_falso@10.10.10.20's password: 
Permission denied, please try again.
soporte_falso@10.10.10.20's password: 
soporte_falso@10.10.10.20: Permission denied (publickey,password).
````
````
Peticiones HTTP con curl
┌──(kali㉿linux)-[~]
└─$ curl -s http://dvwa.lab.local:8080/admin_panel > /dev/null
                                                                             
┌──(kali㉿linux)-[~]
└─$ curl -s http://dvwa.lab.local:8080/.env > /dev/null  
                                                        
````
- logs de los intentos de conexion.
````
Logs desde el servidor 
server@server:~$ sudo grep -E "Invalid user|Failed password" /var/log/auth.log | tail -n 10
[sudo] password for server: 
2026-11-30T07:23:48.006236+00:00 server sshd[3308]: Failed password for server from 10.10.10.10 port 52080 ssh2
2026-12-04T07:33:48.606109+00:00 server sshd[3810]: Failed password for server from 10.10.10.10 port 50452 ssh2
2026-12-04T14:22:19.962875+00:00 server sshd[8404]: Invalid user soporte_falso from 10.10.10.10 port 52424
2026-12-04T14:22:28.289747+00:00 server sshd[8404]: Failed password for invalid user soporte_falso from 10.10.10.10 port 52424 ssh2
2026-12-04T14:22:34.326972+00:00 server sshd[8404]: Failed password for invalid user soporte_falso from 10.10.10.10 port 52424 ssh2
2026-12-04T14:22:40.657266+00:00 server sshd[8404]: Failed password for invalid user soporte_falso from 10.10.10.10 port 52424 ssh2
2026-12-04T15:10:48.444998+00:00 server sudo:   server : TTY=pts/1 ; PWD=/home/server ; USER=root ; COMMAND=/usr/bin/grep -E 'Invalid user|Failed password' /var/log/auth.log
````
- Enumeracion WEB.
````
Enumeracion 404 
server@server:~$ sudo docker exec dvwa tail -n 15 /var/log/apache2/access.log
[sudo] password for server: 
10.10.10.10 - - [04/Dec/2026:07:45:07 +0000] "GET /login.php HTTP/1.1" 200 1192 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
10.10.10.10 - - [04/Dec/2026:14:30:28 +0000] "GET /admin_panel HTTP/1.1" 404 452 "-" "curl/8.21.0"
10.10.10.10 - - [04/Dec/2026:14:50:57 +0000] "GET /.env HTTP/1.1" 404 445 "-" "curl/8.21.0"
10.10.10.10 - - [04/Dec/2026:14:59:57 +0000] "GET /backup.sql HTTP/1.1" 404 451 "-" "curl/8.21.0"
````
