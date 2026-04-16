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

---------------------------------------------------------------------

SEGURANÇA IMPLEMENTADA (FASE 2)

O sistema implementa os seguintes mecanismos de segurança:

TLS (SSL)
A comunicação entre cliente e servidor é feita através de TLS.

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

nonce + SHA-256(jar)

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
 │   └── ReportService.java
 │
 ├── storage/
 │   ├── DeviceLogRepository.java
 │   ├── DeviceRepository.java
 │   ├── DeviceStateRepository.java
 │   ├── FileLayout.java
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

data/houses.txt
data/houses.txt.hash

data/device_state.txt
data/device_state.txt.hash

data/section_counters.txt
data/section_counters.txt.hash

data/attestation.txt
data/attestation.txt.hash

data/pbe.salt

data/certs/
certificados dos utilizadores

data/logs/
histórico de dispositivos

data/reports/
relatórios gerados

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
utilizador novo criado no servidor

OK-USER
utilizador autenticado com sucesso

WRONG-PWD
password incorreta

---------------------------------------------------------------------

COMANDOS DISPONÍVEIS

Após autenticação:

CREATE <hm>
ADD <user1> <hm> <s>
RD <hm> <s>
EC <hm> <d> <int>
RT <hm>
RH <hm> <d>
EXIT

---------------------------------------------------------------------

CREATE <hm>

Cria uma nova casa.
O utilizador torna-se owner.

Exemplo:

CREATE Casa1

Resposta:

OK

Se já existir:

NOK

---------------------------------------------------------------------

ADD <user> <hm> <s>

Adiciona utilizador com permissão para secção.

Exemplo:

ADD bob Casa1 P

Só o owner pode executar.

---------------------------------------------------------------------

RD <hm> <s>

Regista dispositivo numa secção.

Exemplo:

RD Casa1 P

Dispositivos são numerados automaticamente:

P1
P2
P3

---------------------------------------------------------------------

EC <hm> <d> <valor>

Envia valor ao dispositivo.

Intervalo permitido:

0 a 600

Exemplo:

EC Casa1 P1 45

---------------------------------------------------------------------

RT <hm>

Obtém último estado dos dispositivos da casa.

Gera:

data/reports/RT_<user>_<house>.txt

---------------------------------------------------------------------

RH <hm> <d>

Obtém histórico do dispositivo.

Gera:

data/logs/<house>_<device>.csv

Formato:

timestamp,value

Exemplo:

2026-03-20T10:30,45

---------------------------------------------------------------------

EXIT

Termina sessão.

Resposta:

BYE

---------------------------------------------------------------------

CÓDIGOS DE RESPOSTA

OK
operação realizada com sucesso

NOK
erro genérico

NOHM
casa não existe

NOD
dispositivo não existe

NOUSER
utilizador não existe

NOPERM
sem permissão

NODATA
sem dados

NOK-INTEGRITY
ficheiro alterado ou password-cifra incorreta

---------------------------------------------------------------------

ATTESTATION

Antes da autenticação:

o cliente envia prova de integridade do jar.

O servidor verifica:

SHA-256(nonce + jar)

Resultado:

ATTESTATION_OK
ou
ATTESTATION_FAILED

---------------------------------------------------------------------

LIMITAÇÕES

O sistema assume que:
- os ficheiros de dados não são alterados manualmente
- os certificados são válidos
- os truststores estão corretamente configurados
- o cliente executa o jar esperado pelo servidor

Se a password-cifra estiver errada, o servidor não consegue ler os ficheiros protegidos.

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