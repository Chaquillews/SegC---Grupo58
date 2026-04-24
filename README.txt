SPERTA — Sistema de Gestão de Casas Inteligentes
Segurança e Confiabilidade

DESCRIÇÃO

O SPERTA é um sistema cliente-servidor para gestão de casas inteligentes
e dispositivos IoT, garantindo comunicação segura, autenticação,
controlo de permissões e proteção de dados.

O sistema permite:
- autenticar utilizadores com segurança
- criar casas inteligentes
- adicionar utilizadores a casas
- registar dispositivos por secção
- enviar estados para dispositivos
- gerar relatórios
- consultar histórico de dispositivos
- verificar integridade da aplicação cliente (attestation)
- proteger ficheiros do servidor com cifragem
- garantir confidencialidade dos comandos enviados

---------------------------------------------------------------------

SEGURANÇA IMPLEMENTADA (FASE 2)

TLS (SSL)
A comunicação entre cliente e servidor é feita através de TLS
com autenticação baseada em certificados.

Certificados digitais
O servidor possui certificado digital próprio.
No primeiro login de cada utilizador é registado o certificado do cliente.

Passwords protegidas
As passwords não são guardadas em claro.
São armazenadas usando:

hash(password || salt)

Integridade de ficheiros
Os ficheiros de dados possuem ficheiros .hash com SHA-256.

Se um ficheiro for alterado manualmente, o servidor termina com:

NOK-INTEGRITY

Attestation da aplicação cliente
O cliente prova ao servidor que está a executar a versão correta do programa.

É utilizado:

SHA-256(nonce + jar)

Cifragem de ficheiros do servidor
Os ficheiros críticos são cifrados com:

PBE + AES-128

usando uma password fornecida no arranque do servidor.

O salt usado na derivação da chave é guardado em:

data/pbe.salt

Ficheiros protegidos por cifragem:
- houses.txt
- attestation.txt

---------------------------------------------------------------------

CONFIDENCIALIDADE DOS DADOS (FASE 2)

O sistema implementa confidencialidade fim-a-fim para comandos EC.

Cada secção (P, S, E, G, L, M) possui uma chave simétrica (AES).

Funcionamento:

1. CREATE
   O owner gera uma chave AES por secção

2. ADD
   A chave da secção é cifrada com a public key do utilizador (RSA)

3. EC
   O valor enviado ao dispositivo é cifrado com AES

4. RT / RH
   O servidor envia dados cifrados
   O cliente decifra localmente usando a sua chave privada

O servidor nunca conhece os valores em claro.

---------------------------------------------------------------------

ARQUITETURA

O sistema é composto por dois componentes principais:

CLIENTE
Permite ao utilizador executar comandos sobre casas e dispositivos.

Classe principal:
client.SpertaClient

SERVIDOR
Responsável por autenticação, gestão de dados, permissões e relatórios.

Classe principal:
server.SpertaServer

---------------------------------------------------------------------

ESTRUTURA DO PROJETO

src/
 ├── client/
 │   ├── ClientConnection.java
 │   └── SpertaClient.java
 │
 ├── server/
 │   ├── ClientHandler.java
 │   └── SpertaServer.java
 │
 ├── service/
 │   ├── AttestationService.java
 │   ├── AuthService.java
 │   ├── DeviceService.java
 │   ├── HouseService.java
 │   ├── PermissionService.java
 │   ├── SectionKeyService.java
 │   ├── SecureCommandService.java
 │   ├── SecureReportService.java
 │   └── ReportService.java
 │
 ├── storage/
 │   ├── DeviceRepository.java
 │   ├── EncryptedDeviceStateRepository.java
 │   ├── EncryptedDeviceLogRepository.java
 │   ├── SectionKeyRepository.java
 │   ├── HouseRepository.java
 │   ├── PermissionRepository.java
 │   ├── SectionCounterRepository.java
 │   └── UserRepository.java
 │
 ├── model/
 │   ├── Device.java
 │   ├── House.java
 │   ├── Permission.java
 │   └── User.java
 │
 └── common/
     ├── AsymmetricCryptoUtil.java
     ├── SymmetricCryptoUtil.java
     ├── EncryptedPayload.java
     ├── CertificateUtils.java
     ├── CommandParser.java
     ├── Constants.java
     ├── HashUtils.java
     ├── IntegrityUtils.java
     ├── PbeFileCrypto.java
     ├── ResponseCode.java
     └── TlsUtils.java

---------------------------------------------------------------------

PERSISTÊNCIA DE DADOS

Os dados são guardados na pasta:

data/

Ficheiros utilizados:

data/users.txt
data/users.txt.hash

data/houses.txt (cifrado)
data/houses.txt.hash

data/section_counters.txt
data/section_counters.txt.hash

data/device_state_secure.txt (cifrado)

data/attestation.txt (cifrado)
data/attestation.txt.hash

data/pbe.salt

data/certs/
certificados dos utilizadores

data/keys/
chaves de secção cifradas por utilizador

data/logs/
histórico cifrado (.elog)

data/reports/
relatórios decifrados no cliente

---------------------------------------------------------------------

COMPILAÇÃO

Executar na raiz do projeto:

javac -d bin $(find src -name "*.java")

Criar jars:

jar cfe sperta-client.jar client.SpertaClient -C bin .
jar cfe sperta-server.jar server.SpertaServer -C bin .

---------------------------------------------------------------------

EXECUÇÃO

INICIAR SERVIDOR

java -cp bin server.SpertaServer <password-cifra> <keystore> <password-keystore>

Exemplo:

java -cp bin server.SpertaServer password-cifra server.p12 changeit

O servidor inicia no porto 22345.

---------------------------------------------------------------------

INICIAR CLIENTE

java -cp bin client.SpertaClient \
<host> \
<truststore> \
<truststore-password> \
<keystore> \
<keystore-password> \
<user> \
<password>

Exemplo:

java -cp bin client.SpertaClient \
127.0.0.1 \
client-truststore.p12 \
trustpass \
client-keystore.p12 \
keypass \
chaquil \
1234

---------------------------------------------------------------------

EXECUÇÃO COM JAR

Servidor:

java -jar sperta-server.jar password-cifra server.p12 changeit

Cliente:

java -jar sperta-client.jar \
127.0.0.1 \
client-truststore.p12 \
trustpass \
client-keystore.p12 \
keypass \
<user> \
<password>

---------------------------------------------------------------------

AUTENTICAÇÃO

Podem ocorrer três situações:

OK-NEW-USER
utilizador novo criado

OK-USER
utilizador autenticado

WRONG-PWD
password incorreta

---------------------------------------------------------------------

COMANDOS DISPONÍVEIS

CREATE <hm>
ADD <user1> <hm> <s>
RD <hm> <s>
EC <hm> <d> <int>
RT <hm>
RH <hm> <d>
EXIT

---------------------------------------------------------------------

RT <hm>

Obtém último estado dos dispositivos.

Os dados são enviados cifrados pelo servidor e decifrados no cliente.

Gera no cliente:

data/reports/RT_<user>_<house>.txt

---------------------------------------------------------------------

RH <hm> <d>

Obtém histórico do dispositivo.

Os dados são enviados cifrados pelo servidor e decifrados no cliente.

Gera no cliente:

data/reports/<house>_<device>.csv

Formato:

timestamp,value

---------------------------------------------------------------------

CÓDIGOS DE RESPOSTA

OK
NOK
NOHM
NOD
NOUSER
NOPERM
NODATA
NOK-INTEGRITY

---------------------------------------------------------------------

LIMITAÇÕES

- Os ficheiros não devem ser alterados manualmente
- Não existe revogação de chaves de secção
- Certificados são geridos manualmente
- Não existe rotação automática de chaves

---------------------------------------------------------------------

AUTORES

Grupo SegC-058

Chaquil Lewis — 58812  
José Matusse — 56996  

---------------------------------------------------------------------

NOTAS

Todos os dados são guardados automaticamente na pasta data/.

O sistema suporta múltiplos clientes em simultâneo.

Os ficheiros críticos estão protegidos contra:
- alteração manual
- acesso não autorizado
- execução de cliente adulterado

O servidor nunca tem acesso aos valores em claro dos dispositivos.