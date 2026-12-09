# Proveniência do recorte analítico

Este componente adapta o padrão de invocação de `Compactor.compress` do ARTEX 0.3.15, originalmente desenvolvido por Autumn-27 e preservado no commit `e6ec56999175509551a1e43a3ee3b053d0941bd9` de Hinln/ARTEX. A adaptação mantém a sequência de prompt controlado pelo host, contexto serializado com referências de evidência, resposta limitada e chamada `Complete`.

Fonte imutável: https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/compaction.go#L514-L529

Modificações para este projeto, em 06/12/2026: tipos locais independentes, prompt defensivo, entrada pseudonimizada, candidatos de contenção fornecidos pelo host, validação estrita de saída e proveniência, expiração, limite de concorrência, budgets de contexto/resposta, transporte OpenAI novo usando apenas a biblioteca padrão Go e CLI opt-in. O pacote não importa o SDK Norma, o pacote `agent` original, ferramentas, shell, MCP, scanners, stores ou banco de dados do ARTEX. Não há loop de execução de ferramentas nem acesso ao firewall.

O código deste diretório é oferecido sob GNU Affero General Public License versão 3, conforme o arquivo `LICENSE` copiado integralmente do snapshot ARTEX acima. A adaptação e sua proveniência não equivalem à execução integral do ARTEX original, a uma auditoria completa de segurança ou à comprovação de qualidade de detecção.

O backend remoto só é selecionado explicitamente com `--openai`, exige `OPENAI_API_KEY` e `ARTEX_LLM_MODEL`, e envia apenas ao endpoint fixo `https://api.openai.com/v1/chat/completions`. Sem backend explícito, a CLI retorna `provider_unavailable`. `--fixture-response` usa um arquivo local para teste sem rede. O arquivo de teste não é uma chamada ao ARTEX original nem um resultado real de IA.

O digest é um vínculo opaco calculado e armazenado pelo host. Este componente exige que a resposta o repita; o host continua responsável por verificar a integridade canônica do pacote, as evidências atuais, os vínculos do ativo e a política antes de qualquer ação. Nenhuma classificação do modelo é uma autorização de execução.

Modificações adicionais em 07/12/2026: pipeline local em Go nos pacotes `native/eve`, `native/policy`, `native/ledger` e `native/safejson`, e CLI de lote `cmd/pfsense-ligth`, sob a mesma AGPL-3.0-only. A CLI nativa usa `-analysis none` por padrão, `-analysis fixture` para teste sem rede e `-analysis openai` para seleção explícita do cliente remoto. Ela não instala serviço, abre listener ou altera regras do firewall. A execução em pfSense registrada em `../NATIVE-VALIDATION.json` usou somente fixtures sintéticas e usuário sem privilégios.

Modificações em 08/12/2026: leitura local verificável em `native/localinput`, controles de proveniência na CLI e verificador separado `cmd/local-source-lab`. O adaptador `native/labpf` e `cmd/artex-lab-enforce` exercitam aplicação PF real exclusivamente no laboratório, com interface e endereços fixos, validação local e expiração curta. Esses executores pertencem ao operador e não são ferramentas do analisador. Eventos e resposta ARTEX do ensaio permanecem sintéticos; `../PF-LAB-VALIDATION.json` registra o escopo.


Go standard library copyright notice (BSD-3-Clause):

Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
