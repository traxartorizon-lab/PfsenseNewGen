# Instalador offline: estado e requisitos

Ainda não existe ISO personalizada inicializável. O Netgate Installer original permanece intacto; as mídias em `artifacts/native` contêm dados de teste e não são instaladores.

`Export-EFIBootImage.ps1` verifica a ISO original e extrai seu boot EFI. `Capture-LabDisk.ps1` exige a VM própria desligada e um registro de template sanitizado; captura um VHD novo e confere o conteúdo descomprimido independentemente. `New-TransferMedia.ps1` prepara a transferência para o construtor FreeBSD. Os dois últimos ainda não foram executados em modo Apply. Por padrão exibem somente o plano.

A formatação da transferência é restrita a um VHDX novo de 8 GiB. O script prova caminho, identificador, associação ao disco virtual, tamanho, ausência de partições e que o disco não é de boot/sistema antes de formatar. Nenhum disco físico existente é um destino válido.

Antes da captura, o template precisa remover credenciais, certificados, chaves SSH, usuários de testes, logs, sessões e decisões de laboratório; manter WAN/SSH desativados; e preparar geração de identidade exclusiva. A primeira inicialização deve gerar nova credencial administrativa e certificado local antes de permitir WAN. A mudança de configuração antecipada exige reinicialização para que o boot oficial releia o XML; uma falha não pode reativar WAN. A senha inicial ficará em arquivo privado acessível no console, sem impressão em relatórios ou inclusão na ISO.

**Apenas apagar arquivos na VM utilizada não sanitiza uma imagem bruta:** blocos livres e snapshots podem reter chaves ou configurações antigas. A captura exige comprovação de sistema de arquivos novo, preenchido somente com a árvore sanitizada e a configuração de fábrica. Não pode copiar blocos livres do laboratório. O construtor dessa árvore e sua verificação ainda precisam ser implementados; nenhum registro de selagem válido foi gerado.

O instalador deve verificar toda a imagem comprimida e descomprimida antes da escrita, excluir a mídia de boot dos destinos e pedir confirmação digitada com identificação do disco. São necessários verificação após escrita, boot em uma segunda VM com NICs desconectadas e teste das identidades exclusivas. Light e High usarão o mesmo núcleo, com perfil de recursos selecionado na instalação.

A construção e todos esses ensaios continuam pendentes. Não usar os scripts como instalador de produção nem confundir checksums com garantia de ausência de vulnerabilidades.

O [plano do construtor](BUILD-DESIGN.md) descreve a montagem de um filesystem novo, sem clonagem bruta do disco usado. A inspeção nativa necessária para concretizá-lo está disponível como ação fixa `InspectOfflineSource` no laboratório; ainda aguarda execução.
