/**
 * Clash Meta (Mihomo) 四端全兼容防泄露终极版 v1.7.3
 * 修复重点：
 * - Gemini 全家桶并入 [09] AI（引入 blackmatrix7 Gemini 规则集，避免与 [04] Google 混用出口）
 * - AI 规则组补齐国外主流模型与平台（Mistral / Cohere / Groq / Hugging Face / Copilot / OpenRouter 等）
 * - AI 规则组补充 Meta AI（meta.ai / ai.meta.com）与国模域名（chatglm、stepfun、minimax.io、kimi.ai 等）
 * - 地区分组改为大洲划分（亚洲 / 美洲 / 欧洲），19 组精简为 16 组
 * - 补全塔科夫 .ru 域名 DIRECT 放行与 fake-ip-filter（修复 gw-pvp.escapefromtarkov.ru 403）
 * - 新增逃离塔科夫进程与域名 DIRECT 放行及 fake-ip-filter（兼容雷神加速器，防系统代理误送美国节点）
 * - 修复 [09] AI 与各地区策略组正则缩写词边界匹配（防 Russia/Australia 等误分类）
 * - 恢复 STUN/TURN 拦截规则（DOMAIN-KEYWORD stun/turn 与 UDP 19302），防止 WebRTC 泄露真实公网 IP
 */

function main(config) {
  // 1. 节点安全清洗：自动剔除名字为空或缺失必填参数的残缺 mieru 节点
  if (Array.isArray(config.proxies)) {
    config.proxies = config.proxies.filter((p) => {
      if (!p || !p.name || String(p.name).trim() === "") return false;
      if (p.type === "mieru") {
        if (!p.username || !p.password || !p.transport) return false;
      }
      return true;
    });
  }

  // 2. 基础全局配置与防泄露 DNS 覆写
  Object.assign(config, {
    "mixed-port": 7890,
    "socks-port": 7891,
    "allow-lan": true,
    "bind-address": "*",
    "mode": "rule",
    "log-level": "info",
    "ipv6": false,
    "tcp-concurrent": true,
    "unified-delay": true,
    "keep-alive-interval": 30,
    "find-process-mode": "always",
    "profile": {
      "store-selected": true,
      "store-fake-ip": true
    },
    "tun": {
      "enable": true,
      "stack": "mixed",
      "strict-route": true,
      "dns-hijack": ["any:53", "tcp://any:53", "any:853"],
      "auto-route": true,
      "auto-detect-interface": true,
      "mtu": 1500
    },
    "sniffer": {
      "enable": true,
      "parse-pure-ip": true,
      "override-destination": true,
      "sniff": {
        "TLS": { "ports": [443, 8443] },
        "HTTP": { "ports": [80, "8080-8088"] },
        "QUIC": { "ports": [443, 8443] }
      },
      "skip-domain": [
        "Mijia Cloud",
        "+.push.apple.com",
        "+.apple.com"
      ]
    },
    "dns": {
      "enable": true,
      "listen": "0.0.0.0:1053",
      "ipv6": false,
      "respect-rules": true,
      "enhanced-mode": "fake-ip",
      "fake-ip-range": "198.18.0.1/16",
      "fake-ip-filter": [
        "+.lan",
        "+.local",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        "time.*.com",
        "time.*.gov",
        "time.*.apple.com",
        "pool.ntp.org",
        "+.push.apple.com",
        "mesu.apple.com",
        "swscan.apple.com",
        "swquery.apple.com",
        "+.escapefromtarkov.com",
        "+.escapefromtarkov.ru",
        "+.battlestategames.com",
        "+.battlestategames.ru",
        "+.tarkov.com",
        "+.tarkov.ru",
        "+.eft-project.com",
        "+.battleye.com"
      ],
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.4.4/dns-query"],
      "proxy-server-nameserver": ["https://223.5.5.5/dns-query"],
      "direct-nameserver": ["https://223.5.5.5/dns-query"]
    }
  });

  const commonExcludeFilter = "^(?i)(?!.*(官网|套餐|流量|异常|剩余|过期|失效|维护|高倍|倍率|测试|Test|备用|到期|重置)).*$";
  const junkNameFilter = "(?i)官网|套餐|流量|异常|剩余|过期|失效|维护|高倍|倍率|测试|Test|备用|到期|重置";

  // 3. 策略组覆写
  config["proxy-groups"] = [
    {
      name: "[01] Proxy",
      type: "select",
      "include-all": true,
      proxies: ["[02] AutoTest", "[03] Failover", "[11] 亚洲", "[12] 美洲", "[13] 欧洲", "DIRECT"]
    },
    {
      name: "[02] AutoTest",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 120,
      tolerance: 50,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[03] Failover",
      type: "fallback",
      url: "https://www.google.com/generate_204",
      interval: 120,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[04] Google",
      type: "select",
      proxies: ["[01] Proxy", "[02] AutoTest", "[11] 亚洲", "[12] 美洲", "[13] 欧洲", "DIRECT"],
      "include-all": true
    },
    {
      name: "[05] Telegram",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 300,
      tolerance: 100,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[06] PikPak",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 300,
      tolerance: 100,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[07] Twitter",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 120,
      tolerance: 50,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[08] YouTube",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 120,
      tolerance: 50,
      "include-all": true,
      filter: commonExcludeFilter
    },
    {
      name: "[09] AI",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 120,
      tolerance: 50,
      "include-all": true,
      filter: "(?i)(?<![a-z])(us|jp|sg|tw)(?![a-z])|美国|日本|新加坡|台湾|United States|Japan|Singapore|Taiwan"
    },
    {
      name: "[10] Kark",
      type: "select",
      "include-all": true,
      proxies: ["[11] 亚洲", "[12] 美洲", "[13] 欧洲", "[01] Proxy", "DIRECT"],
      filter: commonExcludeFilter
    },
    {
      name: "[11] 亚洲",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 300,
      tolerance: 100,
      "include-all": true,
      "exclude-filter": junkNameFilter,
      filter: "(?i)香港|台湾|台北|新北|日本|东京|大阪|韩国|首尔|新加坡|狮城|马来西亚|吉隆坡|泰国|曼谷|越南|菲律宾|马尼拉|印尼|印度尼西亚|雅加达|印度|孟买|巴基斯坦|孟加拉|斯里兰卡|尼泊尔|蒙古|哈萨克|乌兹别克|以色列|沙特|阿联酋|迪拜|卡塔尔|科威特|巴林|阿曼|伊朗|伊拉克|约旦|黎巴嫩|土耳其|(?<![a-z])(hk|tw|jp|kr|sg|my|th|vn|ph|id|kz|ae|sa|il)(?![a-z])|Hong Kong|Taiwan|Japan|Tokyo|Osaka|Korea|Seoul|Singapore|Malaysia|Kuala|Thailand|Bangkok|Vietnam|Philippines|Manila|Indonesia|Jakarta|India|Mumbai|Pakistan|Bangladesh|Sri Lanka|Mongolia|Kazakh|Uzbek|Israel|Saudi|Dubai|Emirates|Qatar|Kuwait|Bahrain|Oman|Iran|Iraq|Turkey"
    },
    {
      name: "[12] 美洲",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 300,
      tolerance: 100,
      "include-all": true,
      "exclude-filter": junkNameFilter,
      filter: "(?i)美国|洛杉矶|圣何塞|圣克拉拉|西雅图|达拉斯|凤凰城|波特兰|俄勒冈|费利蒙|硅谷|拉斯维加斯|纽约|芝加哥|迈阿密|亚特兰大|阿什本|加拿大|多伦多|温哥华|蒙特利尔|墨西哥|巴西|阿根廷|智利|哥伦比亚|秘鲁|委内瑞拉|厄瓜多尔|乌拉圭|巴拉圭|玻利维亚|巴拿马|哥斯达黎加|危地马拉|古巴|(?<![a-z])(us|ca|mx|br|ar|cl|co|pe)(?![a-z])|United States|America|Los Angeles|San Jose|Santa Clara|Seattle|Dallas|Phoenix|Portland|Oregon|Fremont|Silicon Valley|Las Vegas|New York|Chicago|Miami|Atlanta|Ashburn|Canada|Toronto|Vancouver|Montreal|Mexico|Brazil|Argentina|Chile|Colombia|Peru"
    },
    {
      name: "[13] 欧洲",
      type: "url-test",
      url: "https://www.google.com/generate_204",
      interval: 300,
      tolerance: 100,
      "include-all": true,
      "exclude-filter": junkNameFilter,
      filter: "(?i)英国|伦敦|德国|法兰克福|荷兰|阿姆斯特丹|法国|巴黎|意大利|米兰|西班牙|马德里|瑞典|斯德哥尔摩|瑞士|苏黎世|波兰|华沙|芬兰|赫尔辛基|挪威|丹麦|爱尔兰|都柏林|奥地利|维也纳|比利时|布鲁塞尔|捷克|布拉格|匈牙利|布达佩斯|罗马尼亚|保加利亚|希腊|葡萄牙|乌克兰|基辅|俄罗斯|莫斯科|圣彼得堡|白俄罗斯|塞尔维亚|克罗地亚|斯洛文尼亚|斯洛伐克|立陶宛|拉脱维亚|爱沙尼亚|冰岛|卢森堡|(?<![a-z])(uk|gb|de|nl|fr|es|se|ch|pl|fi|dk|ie|cz|hu|ro|bg|gr|pt|ua|ru|rs|hr|si|sk|lt|lv|ee|lu)(?![a-z])|United Kingdom|London|Germany|Frankfurt|Netherlands|Amsterdam|France|Paris|Italy|Milan|Spain|Madrid|Sweden|Stockholm|Switzerland|Zurich|Poland|Warsaw|Finland|Helsinki|Norway|Oslo|Denmark|Copenhagen|Ireland|Dublin|Austria|Vienna|Belgium|Brussels|Czech|Prague|Hungary|Budapest|Romania|Bulgaria|Greece|Portugal|Ukraine|Kyiv|Russia|Moscow|Serbia|Croatia|Lithuania|Latvia|Estonia|Iceland|Luxembourg"
    },
    {
      name: "[14] CatchAll",
      type: "select",
      proxies: ["[01] Proxy", "[02] AutoTest", "DIRECT"]
    },
    { name: "[15] Direct", type: "select", proxies: ["DIRECT", "[01] Proxy"] },
    { name: "[16] Reject", type: "select", proxies: ["REJECT", "DIRECT"] }
  ];

  // 4. 外部规则集覆写
  config["rule-providers"] = {
    reject: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt" },
    proxy: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt" },
    direct: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt" },
    apple: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt" },
    icloud: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/icloud.txt" },
    gfw: { type: "http", format: "yaml", interval: 86400, behavior: "domain", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/gfw.txt" },
    cncidr: { type: "http", format: "yaml", interval: 86400, behavior: "ipcidr", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt" },
    lancidr: { type: "http", format: "yaml", interval: 86400, behavior: "ipcidr", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/lancidr.txt" },
    telegram: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram.yaml" },
    telegramcidr: { type: "http", format: "yaml", interval: 86400, behavior: "ipcidr", url: "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt" },
    twitter: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Twitter/Twitter.yaml" },
    youtube: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/YouTube/YouTube.yaml" },
    google: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Google/Google.yaml" },
    pikpak: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/PikPak/PikPak.yaml" },
    ai: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.yaml" },
    gemini: { type: "http", format: "yaml", interval: 86400, behavior: "classical", url: "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Gemini/Gemini.yaml" }
  };

  // 5. 分流规则覆写
  config["rules"] = [
    // 0. 防 WebRTC 泄露：拒绝 STUN/TURN 探测，避免网页读到真实公网 IP
    "DOMAIN-KEYWORD,stun,REJECT",
    "DOMAIN-KEYWORD,turn,REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT",

    // 0.5 逃离塔科夫与反作弊直连放行（交由雷神等加速器接管，避免 Clash 代理误送美/港节点）
    "PROCESS-NAME,BsgLauncher.exe,DIRECT",
    "PROCESS-NAME,EscapeFromTarkov.exe,DIRECT",
    "PROCESS-NAME,EscapeFromTarkov_BE.exe,DIRECT",
    "PROCESS-NAME,BEService.exe,DIRECT",
    "PROCESS-NAME,BEService_x64.exe,DIRECT",
    "DOMAIN-SUFFIX,escapefromtarkov.com,DIRECT",
    "DOMAIN-SUFFIX,escapefromtarkov.ru,DIRECT",
    "DOMAIN-SUFFIX,battlestategames.com,DIRECT",
    "DOMAIN-SUFFIX,battlestategames.ru,DIRECT",
    "DOMAIN-SUFFIX,tarkov.com,DIRECT",
    "DOMAIN-SUFFIX,tarkov.ru,DIRECT",
    "DOMAIN-SUFFIX,eft-project.com,DIRECT",

    // 1. 桌面端与 Android AI 进程规则
    "PROCESS-NAME,Antigravity,[09] AI",
    "PROCESS-NAME,Cursor,[09] AI",
    "PROCESS-NAME,Cursor Helper,[09] AI",
    "PROCESS-NAME,Windsurf,[09] AI",
    "PROCESS-NAME,Claude,[09] AI",
    "PROCESS-NAME,Claude Helper,[09] AI",
    "PROCESS-NAME,Codex,[09] AI",
    "PROCESS-NAME,Hermes,[09] AI",
    "PROCESS-NAME,hermes.exe,[09] AI",
    "PROCESS-NAME,com.google.android.apps.bard,[09] AI",
    "PROCESS-NAME,com.openai.chatgpt,[09] AI",

    // 2. [10] Kark 系列专属规则
    "PROCESS-NAME,com.kraken.pay.app,[10] Kark",
    "PROCESS-NAME,com.kraken.invest.app,[10] Kark",
    "PROCESS-NAME,com.kraken.superapp,[10] Kark",
    "PROCESS-NAME,com.kraken.trade,[10] Kark",
    "DOMAIN-KEYWORD,kark,[10] Kark",
    "DOMAIN-KEYWORD,krak,[10] Kark",
    "DOMAIN-KEYWORD,kraken,[10] Kark",
    "DOMAIN-SUFFIX,kark.com,[10] Kark",
    "DOMAIN-SUFFIX,kark.app,[10] Kark",
    "DOMAIN-SUFFIX,krak.app,[10] Kark",
    "DOMAIN-SUFFIX,krak.com,[10] Kark",
    "DOMAIN-SUFFIX,kraken.com,[10] Kark",
    "DOMAIN-SUFFIX,kraken.ca,[10] Kark",
    "DOMAIN-SUFFIX,kraken.onl,[10] Kark",
    "DOMAIN-SUFFIX,krakenassets.com,[10] Kark",
    "DOMAIN-SUFFIX,payward.com,[10] Kark",
    "DOMAIN-SUFFIX,cryptowat.ch,[10] Kark",

    // 3. AI 平台全量域名规则
    "DOMAIN-KEYWORD,antigravity,[09] AI",
    "DOMAIN-KEYWORD,hermes,[09] AI",
    "DOMAIN-SUFFIX,cursor.sh,[09] AI",
    "DOMAIN-SUFFIX,cursor.com,[09] AI",
    "DOMAIN-SUFFIX,codeium.com,[09] AI",
    "DOMAIN-SUFFIX,windsurf.com,[09] AI",
    "DOMAIN-SUFFIX,z.ai,[09] AI",
    "DOMAIN-SUFFIX,bigmodel.cn,[09] AI",
    "DOMAIN-SUFFIX,zhipuai.cn,[09] AI",
    "DOMAIN-SUFFIX,qwen.ai,[09] AI",
    "DOMAIN-SUFFIX,qwenlm.ai,[09] AI",
    "DOMAIN-SUFFIX,tongyi.aliyun.com,[09] AI",
    "DOMAIN-SUFFIX,dashscope.aliyuncs.com,[09] AI",
    "DOMAIN-SUFFIX,dashscope.aliyun.com,[09] AI",
    "DOMAIN-SUFFIX,modelscope.cn,[09] AI",
    "DOMAIN-SUFFIX,moonshot.cn,[09] AI",
    "DOMAIN-SUFFIX,kimi.com,[09] AI",
    "DOMAIN-SUFFIX,minimax.chat,[09] AI",
    "DOMAIN-SUFFIX,doubao.com,[09] AI",
    "DOMAIN-SUFFIX,volcengine.com,[09] AI",
    "DOMAIN-SUFFIX,qianfan.baidu.com,[09] AI",
    "DOMAIN-SUFFIX,baichuan-ai.com,[09] AI",
    "DOMAIN-SUFFIX,01.ai,[09] AI",
    "DOMAIN-SUFFIX,xfyun.cn,[09] AI",
    "DOMAIN-SUFFIX,gemini.google.com,[09] AI",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,[09] AI",
    "DOMAIN-SUFFIX,aistudio.google.com,[09] AI",
    "DOMAIN-SUFFIX,makersuite.google.com,[09] AI",
    "DOMAIN-SUFFIX,openai.com,[09] AI",
    "DOMAIN-SUFFIX,chatgpt.com,[09] AI",
    "DOMAIN-SUFFIX,oaistatic.com,[09] AI",
    "DOMAIN-SUFFIX,oaiusercontent.com,[09] AI",
    "DOMAIN-SUFFIX,claude.ai,[09] AI",
    "DOMAIN-SUFFIX,anthropic.com,[09] AI",
    "DOMAIN-SUFFIX,x.ai,[09] AI",
    "DOMAIN-SUFFIX,grok.com,[09] AI",
    "DOMAIN-SUFFIX,perplexity.ai,[09] AI",
    "DOMAIN-SUFFIX,deepseek.com,[09] AI",
    "DOMAIN-SUFFIX,meta.ai,[09] AI",
    "DOMAIN-SUFFIX,ai.meta.com,[09] AI",
    "DOMAIN-SUFFIX,chatglm.cn,[09] AI",
    "DOMAIN-SUFFIX,stepfun.com,[09] AI",
    "DOMAIN-SUFFIX,stepfun.cn,[09] AI",
    "DOMAIN-SUFFIX,minimax.io,[09] AI",
    "DOMAIN-SUFFIX,minimaxi.com,[09] AI",
    "DOMAIN-SUFFIX,kimi.ai,[09] AI",
    "DOMAIN-SUFFIX,lingyiwanwu.com,[09] AI",
    "DOMAIN-SUFFIX,yiyan.baidu.com,[09] AI",
    "DOMAIN-SUFFIX,yuanbao.tencent.com,[09] AI",
    "DOMAIN-SUFFIX,hunyuan.tencent.com,[09] AI",
    "DOMAIN-SUFFIX,siliconflow.cn,[09] AI",
    "DOMAIN-SUFFIX,siliconflow.com,[09] AI",
    // 3.1 国外主流 AI 模型与平台补充
    "DOMAIN-SUFFIX,deepmind.google,[09] AI",
    "DOMAIN-SUFFIX,deepmind.com,[09] AI",
    "DOMAIN-SUFFIX,aiplatform.googleapis.com,[09] AI",
    "DOMAIN-SUFFIX,notebooklm.google.com,[09] AI",
    "DOMAIN-SUFFIX,copilot.microsoft.com,[09] AI",
    "DOMAIN-SUFFIX,githubcopilot.com,[09] AI",
    "DOMAIN-SUFFIX,copilot-proxy.githubusercontent.com,[09] AI",
    "DOMAIN-SUFFIX,openai.azure.com,[09] AI",
    "DOMAIN-SUFFIX,mistral.ai,[09] AI",
    "DOMAIN-SUFFIX,cohere.com,[09] AI",
    "DOMAIN-SUFFIX,huggingface.co,[09] AI",
    "DOMAIN-SUFFIX,hf.co,[09] AI",
    "DOMAIN-SUFFIX,groq.com,[09] AI",
    "DOMAIN-SUFFIX,together.ai,[09] AI",
    "DOMAIN-SUFFIX,together.xyz,[09] AI",
    "DOMAIN-SUFFIX,openrouter.ai,[09] AI",
    "DOMAIN-SUFFIX,replicate.com,[09] AI",
    "DOMAIN-SUFFIX,fireworks.ai,[09] AI",
    "DOMAIN-SUFFIX,cerebras.ai,[09] AI",
    "DOMAIN-SUFFIX,poe.com,[09] AI",
    "DOMAIN-SUFFIX,character.ai,[09] AI",
    "DOMAIN-SUFFIX,midjourney.com,[09] AI",
    "DOMAIN-SUFFIX,stability.ai,[09] AI",
    "DOMAIN-SUFFIX,runwayml.com,[09] AI",
    "DOMAIN-SUFFIX,elevenlabs.io,[09] AI",
    "DOMAIN-SUFFIX,suno.com,[09] AI",
    "DOMAIN-SUFFIX,lumalabs.ai,[09] AI",
    "DOMAIN-SUFFIX,ideogram.ai,[09] AI",
    "DOMAIN-SUFFIX,klingai.com,[09] AI",
    "DOMAIN-SUFFIX,aisandbox-pa.googleapis.com,[09] AI",
    "DOMAIN-SUFFIX,notebooklm.google,[09] AI",
    "RULE-SET,gemini,[09] AI",

    // 4. 流媒体与社交网站（排在 Google 之前）
    "PROCESS-NAME,com.google.android.youtube,[08] YouTube",
    "DOMAIN-SUFFIX,youtube.com,[08] YouTube",
    "DOMAIN-SUFFIX,youtu.be,[08] YouTube",
    "DOMAIN-SUFFIX,googlevideo.com,[08] YouTube",
    "DOMAIN-SUFFIX,ytimg.com,[08] YouTube",
    "DOMAIN-SUFFIX,youtubei.googleapis.com,[08] YouTube",
    "DOMAIN-SUFFIX,x.com,[07] Twitter",
    "DOMAIN-SUFFIX,twitter.com,[07] Twitter",
    "DOMAIN-SUFFIX,twimg.com,[07] Twitter",
    "DOMAIN-SUFFIX,t.me,[05] Telegram",
    "DOMAIN-SUFFIX,tdesktop.com,[05] Telegram",

    // 5. Google 核心服务
    "PROCESS-NAME,com.android.vending,[04] Google",
    "PROCESS-NAME,com.google.android.gms,[04] Google",
    "PROCESS-NAME,com.google.android.gsf,[04] Google",
    "PROCESS-NAME,com.google.android.googlequicksearchbox,[04] Google",
    "DOMAIN-SUFFIX,google.com,[04] Google",
    "DOMAIN-SUFFIX,googleapis.com,[04] Google",
    "DOMAIN-SUFFIX,gstatic.com,[04] Google",
    "DOMAIN-SUFFIX,ggpht.com,[04] Google",
    "DOMAIN-SUFFIX,googleusercontent.com,[04] Google",
    "DOMAIN-SUFFIX,gmail.com,[04] Google",
    "DOMAIN-SUFFIX,1e100.net,[04] Google",
    "DOMAIN-SUFFIX,gvt1.com,[04] Google",
    "DOMAIN-SUFFIX,gvt2.com,[04] Google",
    "DOMAIN-SUFFIX,gvt3.com,[04] Google",
    "DOMAIN-SUFFIX,appspot.com,[04] Google",
    "DOMAIN-SUFFIX,firebaseio.com,[04] Google",
    "DOMAIN-KEYWORD,google,[04] Google",

    // 6. 特殊代理覆盖规则（置于 Apple 规则集之前拦截）
    "DOMAIN,gateway.icloud.com.cn,[01] Proxy",
    "DOMAIN-SUFFIX,browserleaks.com,[01] Proxy",

    // 7. 外部规则集匹配
    "RULE-SET,reject,[16] Reject",
    "RULE-SET,ai,[09] AI",
    "RULE-SET,youtube,[08] YouTube",
    "RULE-SET,google,[04] Google",
    "RULE-SET,telegram,[05] Telegram",
    "RULE-SET,telegramcidr,[05] Telegram,no-resolve",
    "RULE-SET,twitter,[07] Twitter",
    "RULE-SET,pikpak,[06] PikPak",
    "RULE-SET,icloud,[15] Direct",
    "RULE-SET,apple,[15] Direct",
    "RULE-SET,proxy,[01] Proxy",
    "RULE-SET,gfw,[01] Proxy",
    "RULE-SET,direct,[15] Direct",
    "RULE-SET,lancidr,[15] Direct,no-resolve",
    "RULE-SET,cncidr,[15] Direct,no-resolve",

    // 8. 兜底规则
    "GEOIP,LAN,[15] Direct,no-resolve",
    "GEOIP,CN,[15] Direct,no-resolve",
    "MATCH,[14] CatchAll"
  ];

  return config;
}
