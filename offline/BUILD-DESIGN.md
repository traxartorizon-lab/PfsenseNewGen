# Construção da imagem offline

Este documento descreve o próximo construtor; não representa uma ISO produzida.

O caminho previsto é construir um filesystem novo a partir de arquivos verificados, usando `makefs`, e instalar seu conteúdo em partições criadas no destino. Isso evita transportar blocos livres, snapshots e identificadores de partições do laboratório. UFS2 é uma opção documentada pela Netgate e será avaliada para o perfil inicial; a escolha definitiva depende do ensaio de boot e atualização oficial. Não haverá conversão da VM existente.

Antes da cópia, o inventário deve identificar a configuração de fábrica, os arquivos pertencentes aos pacotes oficiais e suas divergências locais. Não copiar a configuração ativa, homes, chaves privadas, bancos de senhas, logs, sessões, leases, backups, certificados de serviço ou estado ARTEX. O banco de pacotes necessário às atualizações exige revisão própria. Excluir arquivos por nome, sozinho, não comprova a sanitização.

O instalador deve verificar o payload inteiro antes de oferecer discos, recusar discos de boot/montados, conferir tamanho e identidade do destino e exigir confirmação digitada. Somente depois criará partições e aplicará o filesystem. A verificação posterior deve reler os dados gravados; hashes de arquivos de entrada não substituem esse teste.

Antes de habilitar interfaces externas, gerar credencial administrativa, certificado e identidades exclusivos. Guardar a credencial somente em arquivo privado no equipamento. O hook antecipado precisa interromper o boot antigo e reiniciar após a configuração, evitando que o processo pai use o XML anterior. Em falha, permanecer sem WAN e sem SSH. Validar duas instalações independentes com NICs desconectadas, sem registrar segredos nas evidências.

Light e High compartilharão o mesmo payload base e selecionarão o perfil na instalação. A integração só poderá ser habilitada após aprovação da release assinada e validação do alvo CE/ABI/PHP. Atualizações da base continuarão no canal oficial; os testes não poderão substituir bibliotecas por pacotes genéricos FreeBSD.

Referências consultadas em 09/12/2026: [UFS no instalador Netgate](https://docs.netgate.com/pfsense/en/latest/install/install-ufs.html), [upgrade oficial](https://docs.netgate.com/pfsense/en/latest/install/upgrade-guide.html), [makefs(8)](https://man.freebsd.org/cgi/man.cgi?query=makefs&sektion=8&manpath=FreeBSD+15.0-RELEASE).
