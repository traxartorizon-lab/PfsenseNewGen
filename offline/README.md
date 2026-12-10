# Instalador offline

Ainda não existe ISO personalizada inicializável. A ISO original permanece intacta em Light e High. As ISOs `factory-tools.iso` são mídias de dados para o laboratório.

O construtor reconstruiu a base CE 2.9.2 usando o arquivo `base.txz` e arquivos conferidos contra o catálogo local de pacotes: 9.919 entradas da base, 38.645 arquivos de pacotes e nenhuma falha. A evidência está em `VALIDATION.json`. Isso não substitui a auditoria de vulnerabilidades da base.

`Build-FactoryTools.ps1` compila as ferramentas offline com Go 1.27.5, inclui as fontes e gera manifestos de hashes. `artex-imagebuild` aceita somente ações de laboratório: preparar a árvore, montar a configuração de fábrica e criar uma imagem UFS2 nova. A montagem trabalha em uma cópia privada e confere novamente o digest da árvore original.

Contas vêm do arquivo original verificado, com todas as senhas bloqueadas. A configuração ativa do laboratório, homes, logs, sessões, certificados e chaves não são fontes da imagem. O banco de pacotes usa o backup transacional do SQLite, inclusive quando a origem está em modo WAL. A conexão à origem é de leitura; somente a cópia privada é compactada, conferida contra o catálogo e normalizada para não carregar WAL/journal.

A configuração de fábrica mantém as interfaces desativadas e chama o inicializador de identidade. Ele gera senha administrativa e certificado exclusivos, grava a senha em arquivo privado local e reinicia antes de prosseguir. A restauração de fábrica repete esse fluxo. A integração ARTEX permanece desativada nas imagens de laboratório.

A criação UFS2 usa `makefs`, preserva permissões e flags via mtree, monta somente o arquivo recém-criado em disco virtual de leitura, compara a árvore e verifica a descompressão independentemente. A montagem de fábrica passou na VM isolada, incluindo as configurações oficiais do PHP, o snapshot transacional do banco e a preservação da árvore original. A criação do filesystem e a primeira inicialização continuam em validação; ainda não há ISO inicializável.

`New-FactoryExchange.ps1` prepara somente um VHDX novo de 8 GiB para transportar entradas e resultados do construtor. Confere identidade e vínculo do disco virtual antes da formatação. Sem `-Apply`, apenas apresenta o plano. Ainda não foi executado em modo Apply.

`Capture-LabDisk.ps1` e `New-TransferMedia.ps1` pertencem ao fluxo anterior, exigem selagem e não foram executados em modo Apply. Não se deve clonar o disco usado após simplesmente apagar arquivos: blocos livres e snapshots podem preservar segredos.

Faltam o instalador inicializável com seleção protegida do destino, verificação após gravação, ensaios em duas instalações independentes, ativação completa do serviço ARTEX e validação de compatibilidade das atualizações oficiais. Light e High compartilharão o núcleo, com seleção do perfil na instalação.