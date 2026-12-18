Below is a list of every default BBOT preset, including its YAML.

<!-- BBOT PRESET YAML -->
## **baddns**

Check for subdomain takeovers and other DNS issues.

??? note "`baddns.yml`"
    ```yaml title="~/.bbot/presets/baddns.yml"
    description: Check for subdomain takeovers and other DNS issues.
    
    modules:
      - baddns
    
    config:
      modules:
        baddns:
          enabled_submodules: [CNAME, MX, TXT, DELEGATION]
          min_severity: LOW
          min_confidence: MEDIUM
    ```



Modules: [0]("")

## **baddns-heavy**

Run all baddns modules and submodules.

??? note "`baddns-heavy.yml`"
    ```yaml title="~/.bbot/presets/baddns-heavy.yml"
    description: Run all baddns modules and submodules.
    
    include:
      - baddns
    
    modules:
      - baddns_zone
      - baddns_direct
    
    config:
      modules:
        baddns:
          enabled_submodules: [CNAME, NS, MX, TXT, references, DMARC, SPF, MTA-STS, WILDCARD, DELEGATION]
          min_severity: INFO
          min_confidence: UNKNOWN
        baddns_zone:
          min_severity: INFO
          min_confidence: UNKNOWN
        baddns_direct:
          min_severity: INFO
          min_confidence: UNKNOWN
    ```



Modules: [0]("")

## **cloud-enum**

Enumerate cloud resources such as storage buckets, etc.

??? note "`cloud-enum.yml`"
    ```yaml title="~/.bbot/presets/cloud-enum.yml"
    description: Enumerate cloud resources such as storage buckets, etc.
    
    include:
      - subdomain-enum
    
    flags:
      - cloud-enum
    ```



Modules: [0]("")

## **code-enum**

Enumerate Git repositories, Docker images, etc.

??? note "`code-enum.yml`"
    ```yaml title="~/.bbot/presets/code-enum.yml"
    description: Enumerate Git repositories, Docker images, etc.
    
    flags:
      - code-enum
    ```



Modules: [0]("")

## **codeql**

Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and skip scripts from out-of-scope hosts.

??? note "`codeql.yml`"
    ```yaml title="~/.bbot/presets/web/codeql.yml"
    description: Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and skip scripts from out-of-scope hosts.
    
    modules:
      - http
      - codeql
    
    config:
      url_querystring_remove: False
      web:
        # CodeQL analyzes pages loaded in the scan's browser, which is off by default
        enable_browser: true
      modules:
        codeql:
          mode: in_scope
          min_severity: error
    ```

Category: web

Modules: [0]("")

## **codeql-heavy**

Discover client-side web vulnerabilities using CodeQL. Limit to "error" and "warning" level findings, and include scripts from out-of-scope hosts.

??? note "`codeql-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/codeql-heavy.yml"
    description: Discover client-side web vulnerabilities using CodeQL. Limit to "error" and "warning" level findings, and include scripts from out-of-scope hosts.
    
    modules:
      - http
      - codeql
    
    config:
      url_querystring_remove: False
      web:
        # CodeQL analyzes pages loaded in the scan's browser, which is off by default
        enable_browser: true
      modules:
        codeql:
          mode: all
          min_severity: warning
    ```

Category: web

Modules: [0]("")

## **codeql-light**

Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and only analyze the page itself, not the scripts it loads.

??? note "`codeql-light.yml`"
    ```yaml title="~/.bbot/presets/web/codeql-light.yml"
    description: Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and only analyze the page itself, not the scripts it loads.
    
    modules:
      - http
      - codeql
    
    config:
      url_querystring_remove: False
      web:
        # CodeQL analyzes pages loaded in the scan's browser, which is off by default
        enable_browser: true
      modules:
        codeql:
          mode: dom_only
          min_severity: error
    ```

Category: web

Modules: [0]("")

## **domino**

Run domino with all but the most benign rules, utilize the spider to find additional endpoints

??? note "`domino.yml`"
    ```yaml title="~/.bbot/presets/web/domino.yml"
    description: Run domino with all but the most benign rules, utilize the spider to find additional endpoints
    
    include:
      - spider
    
    modules:
      - http
      - domino
    
    config:
      web:
        # DOMino scans in the scan's browser, which is off by default
        enable_browser: true
      modules:
        domino:
          rules:
            - xss-basic
            - xss-onclick-getparam
            - xss-onclick-hash
            - xss-referer
            - xss-windowname
            - xss-interaction
            - xss-postmessage
            - xss-js
            - client-side-path-traversal
            - template-injection
            - template-injection-xss
            - get-parameter-discovery
            - prototype-pollution
            - remote-include
            - remote-include-get-parameters
            - jquery
            - eval
            - transform
            - get-parameter-transform
            - html-injection
    ```

Category: web

Modules: [0]("")

## **domino-heavy**

Run domino with all rules on a target, and use spider and wayback to find as many endpoints as possible

??? note "`domino-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/domino-heavy.yml"
    description: Run domino with all rules on a target, and use spider and wayback to find as many endpoints as possible
    
    include:
      - spider
    
    modules:
      - http
      - domino
      - wayback
    
    config:
      web:
        # DOMino scans in the scan's browser, which is off by default
        enable_browser: true
      modules:
        domino:
          rules:
            - reflection
            - xss-basic
            - xss-onclick-getparam
            - xss-onclick-hash
            - xss-referer
            - xss-windowname
            - xss-interaction
            - xss-postmessage
            - xss-js
            - client-side-path-traversal
            - template-injection
            - template-injection-xss
            - get-parameter-discovery
            - get-parameter-reflection
            - transform
            - get-parameter-transform
            - html-injection
            - jquery
            - eval
            - hash-decode
            - postmessage
            - remote-include
            - remote-include-get-parameters
            - prototype-pollution
          suppress_parameter_discovery_reports: False
          # also test the GET parameters other modules find, like form fields
          web_parameters: True
        wayback:
          urls: True
    ```

Category: web

Modules: [0]("")

## **domino-light**

Run domino with a minimal set of rules to only alert on confirmed vulnerabilities

??? note "`domino-light.yml`"
    ```yaml title="~/.bbot/presets/web/domino-light.yml"
    description: Run domino with a minimal set of rules to only alert on confirmed vulnerabilities
    
    modules:
      - http
      - domino
    
    config:
      web:
        # DOMino scans in the scan's browser, which is off by default
        enable_browser: true
      modules:
        domino:
          rules:
            - xss-basic
            - xss-onclick-getparam
            - xss-onclick-hash
            - xss-referer
            - xss-windowname
            - xss-interaction
            - xss-postmessage
            - xss-js
            - prototype-pollution
            - remote-include
    ```

Category: web

Modules: [0]("")

## **dotnet-audit**

Comprehensive scan for all IIS/.NET specific modules and module settings

??? note "`dotnet-audit.yml`"
    ```yaml title="~/.bbot/presets/web/dotnet-audit.yml"
    description: Comprehensive scan for all IIS/.NET specific modules and module settings
    
    
    include:
      - iis-shortnames
    
    modules:
      - http
      - badsecrets
      - webbrute_shortnames
      - webbrute
      - telerik
      - ajaxpro
      - dotnetnuke
      - aspnet_bin_exposure
    
    config:
      modules:
        webbrute:
          extensions: asp,aspx,ashx,asmx,ascx
          ignore_case: True
        webbrute_shortnames:
          find_subwords: True
        telerik:
          rau_confirm_version: True # Identify the exact Telerik version by uploading a benign 1-byte file
          include_subdirs: True # Run against every directory, not the default first received URL per-host
    ```

Category: web

Modules: [0]("")

## **email-enum**

Enumerate email addresses from APIs, web crawling, etc.

??? note "`email-enum.yml`"
    ```yaml title="~/.bbot/presets/email-enum.yml"
    description: Enumerate email addresses from APIs, web crawling, etc.
    
    flags:
      - email-enum
    
    output_modules:
      - emails
    ```



Modules: [0]("")

## **fast**

Scan only the provided targets as fast as possible - no extra discovery

??? note "`fast.yml`"
    ```yaml title="~/.bbot/presets/fast.yml"
    description: Scan only the provided targets as fast as possible - no extra discovery
    
    exclude_modules:
      - excavate
    
    config:
      # only scan the exact targets specified
      scope:
        strict: true
      # speed up dns resolution by doing A/AAAA only - not MX/NS/SRV/etc
      dns:
        minimal: true
      # essential speculation only
      modules:
        speculate:
          essential_only: true
    ```



Modules: [0]("")

## **iis-shortnames**

Recursively enumerate IIS shortnames

??? note "`iis-shortnames.yml`"
    ```yaml title="~/.bbot/presets/web/iis-shortnames.yml"
    description: Recursively enumerate IIS shortnames
    
    flags:
      - iis-shortnames
    
    config:
      modules:
        iis_shortnames:
          # exploit the vulnerability
          detect_only: false
    ```

Category: web

Modules: [0]("")

## **js-audit**

Hunt for leaked credentials and vulnerable libraries in client-side JavaScript

??? note "`js-audit.yml`"
    ```yaml title="~/.bbot/presets/web/js-audit.yml"
    description: Hunt for leaked credentials and vulnerable libraries in client-side JavaScript
    
    
    modules:
      - http
      - trufflehog
      - badsecrets
      - retirejs
      - robots
      - wayback
      - js_unpacker
    
    config:
      modules:
        trufflehog:
          only_verified: false
        robots:
          include_sitemap: true
        wayback:
          urls: true
          archive: true
    ```

Category: web

Modules: [0]("")

## **kitchen-sink**

Everything everywhere all at once

??? note "`kitchen-sink.yml`"
    ```yaml title="~/.bbot/presets/kitchen-sink.yml"
    description: Everything everywhere all at once
    
    include:
      - subdomain-enum
      - cloud-enum
      - code-enum
      - email-enum
      - spider
      - web
      - paramminer
      - webbrute
      - web-screenshots
      - baddns-heavy
      - domino-heavy
      - codeql-heavy
    
    modules:
      - access_bypass
    
    config:
      modules:
        dnsbrute:
          recursive_mutations: true
        dnscommonsrv:
          recursive_mutations: true
        webbrute:
          avoid_wafs: False
        wayback:
          urls: True
          parameters: True
          archive: True
    ```



Modules: [0]("")

## **lightfuzz**

Default fuzzing: all 9 submodules (cmdi, crypto, path, serial, sqli, ssti, xss, esi, ssrf) plus companion modules (badsecrets, hunt, reflected_parameters). POST fuzzing disabled but try_post_as_get enabled, so POST params are retested as GET. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it.

??? note "`lightfuzz.yml`"
    ```yaml title="~/.bbot/presets/web/lightfuzz.yml"
    description: "Default fuzzing: all 9 submodules (cmdi, crypto, path, serial, sqli, ssti, xss, esi, ssrf) plus companion modules (badsecrets, hunt, reflected_parameters). POST fuzzing disabled but try_post_as_get enabled, so POST params are retested as GET. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it."
    
    include:
      - lightfuzz-light
    
    modules:
      - badsecrets
      - hunt
      - nowafpls
      - reflected_parameters
    
    config:
      modules:
        lightfuzz:
          enabled_submodules: [cmdi,crypto,path,serial,sqli,ssti,xss,esi,ssrf]
          try_post_as_get: True
          avoid_wafs: try_bypasses
    ```

Category: web

Modules: [0]("")

## **lightfuzz-heavy**

Aggressive fuzzing: everything in lightfuzz, plus paramminer brute-force parameter discovery (headers, GET params, cookies), POST request fuzzing enabled, try_get_as_post enabled (GET params retested as POST), and robots.txt parsing. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it.

??? note "`lightfuzz-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/lightfuzz-heavy.yml"
    description: "Aggressive fuzzing: everything in lightfuzz, plus paramminer brute-force parameter discovery (headers, GET params, cookies), POST request fuzzing enabled, try_get_as_post enabled (GET params retested as POST), and robots.txt parsing. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it."
    
    include:
      - lightfuzz
    
    flags:
      - web-paramminer
    
    modules:
      - robots
      - wayback
    
    config:
      modules:
        lightfuzz:
          enabled_submodules: [cmdi,crypto,path,serial,sqli,ssti,xss,esi,ssrf]
          disable_post: False
          try_post_as_get: True
          try_get_as_post: True
        wayback:
          urls: True
          parameters: True
    ```

Category: web

Modules: [0]("")

## **lightfuzz-light**

Minimal fuzzing: only path traversal, SQLi, and XSS submodules. No POST requests. No companion modules. Safest option for running alongside larger scans with minimal overhead.

??? note "`lightfuzz-light.yml`"
    ```yaml title="~/.bbot/presets/web/lightfuzz-light.yml"
    description: "Minimal fuzzing: only path traversal, SQLi, and XSS submodules. No POST requests. No companion modules. Safest option for running alongside larger scans with minimal overhead."
    
    modules:
      - http
      - lightfuzz
      
    config:
      url_querystring_remove: False # don't strip off the querystring (BBOT normally does this; but lightfuzz needs it)
      url_querystring_collapse: True # in cases where the same parameter has multiple values, collapse them into a single parameter to save on fuzzing attempts
      modules:
        lightfuzz:
          enabled_submodules: [path,sqli,xss] # only look for the most common vulnerabilities
          disable_post: True # don't send POST requests (less aggressive)
          avoid_wafs: always
    
    conditions:
    - |
      {% if config.web.spider_distance == 0 %}
        {{ warn("Lightfuzz works much better with spider enabled! Consider adding 'spider' or 'spider-heavy' preset.") }}
      {% endif %}
    ```

Category: web

Modules: [0]("")

## **lightfuzz-max**

Maximum fuzzing: everything in lightfuzz-heavy, plus the heavy paramminer variant (1-3 letter brute-force on GET params, case mutation on case-sensitive backends, recycle_words on all paramminer modules), WAF targets are no longer skipped, each unique parameter-value pair is fuzzed individually (no collapsing), common headers like X-Forwarded-For are fuzzed even if not observed, and potential parameters are speculated from JSON/XML response bodies. Significantly increases scan time.

??? note "`lightfuzz-max.yml`"
    ```yaml title="~/.bbot/presets/web/lightfuzz-max.yml"
    description: "Maximum fuzzing: everything in lightfuzz-heavy, plus the heavy paramminer variant (1-3 letter brute-force on GET params, case mutation on case-sensitive backends, recycle_words on all paramminer modules), WAF targets are no longer skipped, each unique parameter-value pair is fuzzed individually (no collapsing), common headers like X-Forwarded-For are fuzzed even if not observed, and potential parameters are speculated from JSON/XML response bodies. Significantly increases scan time."
    
    include:
      - lightfuzz-heavy
      - paramminer-heavy
    
    config:
      url_querystring_collapse: False # in cases where the same parameter is observed multiple times, fuzz them individually instead of collapsing them into a single parameter
      modules:
        lightfuzz:
          force_common_headers: True # Fuzz common headers like X-Forwarded-For even if they're not observed on the target
          enabled_submodules: [cmdi,crypto,path,serial,sqli,ssti,xss,esi,ssrf]
          avoid_wafs: never
        excavate:
          speculate_params: True # speculate potential parameters extracted from JSON/XML web responses
        wayback:
          urls: True
          parameters: True
          archive: True
    ```

Category: web

Modules: [0]("")

## **lightfuzz-xss**

XSS-only: enables only the xss submodule with paramminer_getparams and reflected_parameters. POST fuzzing enabled and try_get_as_post retests every discovered GET parameter as POST, so the nowafpls body-padding bypass gets a chance on WAF-tagged targets (a padded-POST XSS is triggerable from an attacker-controlled form).

??? note "`lightfuzz-xss.yml`"
    ```yaml title="~/.bbot/presets/web/lightfuzz-xss.yml"
    description: "XSS-only: enables only the xss submodule with paramminer_getparams and reflected_parameters. POST fuzzing enabled and try_get_as_post retests every discovered GET parameter as POST, so the nowafpls body-padding bypass gets a chance on WAF-tagged targets (a padded-POST XSS is triggerable from an attacker-controlled form)."
    
    modules:
      - http
      - lightfuzz
      - nowafpls
      - paramminer_getparams
      - reflected_parameters
    
    config:
      url_querystring_remove: False
      url_querystring_collapse: False
      modules:
        lightfuzz:
          enabled_submodules: [xss]
          try_get_as_post: True
          avoid_wafs: try_bypasses
    
    conditions:
      - |
        {% if config.web.spider_distance == 0 %}
          {{ warn("The lightfuzz-xss preset works much better with spider enabled! Consider adding 'spider' or 'spider-heavy' preset.") }}
        {% endif %}
    ```

Category: web

Modules: [0]("")

## **nuclei**

Run nuclei scans against all discovered targets

??? note "`nuclei.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei.yml"
    description: Run nuclei scans against all discovered targets
    
    modules:
      - http
      - nuclei
    
    config:
      modules:
        nuclei:
          directory_only: True # Do not run nuclei on individual non-directory URLs
    
    
    conditions:
      - |
        {% if config.web.spider_distance != 0 %}
          {{ warn("Running nuclei with spider enabled is generally not recommended. Consider removing 'spider' preset.") }}
        {% endif %}
    
    
    
    # Additional Examples:
    
    # Slowing Down Scan
    
    #config:
    #  modules:
    #    nuclei:
    #      ratelimit: 10
    #      concurrency: 5
    
    
    
    
    ```

Category: nuclei

Modules: [0]("")

## **nuclei-budget**

Run nuclei scans against all discovered targets, using budget mode to look for low hanging fruit with greatly reduced number of requests

??? note "`nuclei-budget.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei-budget.yml"
    description: Run nuclei scans against all discovered targets, using budget mode to look for low hanging fruit with greatly reduced number of requests
    
    modules:
      - http
      - nuclei
    
    config:
      modules:
        nuclei:
          mode: budget
          budget: 10
          directory_only: true # Do not run nuclei on individual non-directory URLs
    
    conditions:
      - |
        {% if config.web.spider_distance != 0 %}
          {{ warn("Running nuclei with spider enabled is generally not recommended. Consider removing 'spider' preset.") }}
        {% endif %}
    ```

Category: nuclei

Modules: [0]("")

## **nuclei-heavy**

Run nuclei scans against all discovered targets, allowing for spidering, against ALL URLs, and with additional discovery modules.

??? note "`nuclei-heavy.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei-heavy.yml"
    description: Run nuclei scans against all discovered targets, allowing for spidering, against ALL URLs, and with additional discovery modules.
    
    modules:
      - http
      - nuclei
      - robots
      - urlscan
      - wayback
    
    config:
      modules:
        nuclei:
          directory_only: False # Will run nuclei on ALL discovered URLs - Be careful!
        wayback:
          urls: true
    
    conditions:
      - |
        {% if config.web.spider_distance == 0 and config.modules.nuclei.directory_only == False %}
          {{ warn("The 'nuclei-heavy' preset turns the 'directory_only' limitation off on the nuclei module. To make the best use of this, you may want to enable spidering with 'spider' or 'spider-heavy' preset.") }}
        {% endif %}
    
    
    # Example for also running webbrute
    
    #include:
    #  - webbrute
    ```

Category: nuclei

Modules: [0]("")

## **nuclei-new**

Run nuclei scans against all discovered targets, using only the templates added in the latest nuclei-templates release

??? note "`nuclei-new.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei-new.yml"
    description: Run nuclei scans against all discovered targets, using only the templates added in the latest nuclei-templates release
    
    modules:
      - http
      - nuclei
    
    config:
      modules:
        nuclei:
          new_templates: true
          directory_only: true # Do not run nuclei on individual non-directory URLs
    
    conditions:
      - |
        {% if config.web.spider_distance != 0 %}
          {{ warn("Running nuclei with spider enabled is generally not recommended. Consider removing 'spider' preset.") }}
        {% endif %}
    ```

Category: nuclei

Modules: [0]("")

## **nuclei-recommended**

Run nuclei scans against all discovered targets, using ProjectDiscovery's curated "recommended" template profile

??? note "`nuclei-recommended.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei-recommended.yml"
    description: Run nuclei scans against all discovered targets, using ProjectDiscovery's curated "recommended" template profile
    
    modules:
      - http
      - nuclei
    
    config:
      modules:
        nuclei:
          profile: recommended
          directory_only: true # Do not run nuclei on individual non-directory URLs
    
    conditions:
      - |
        {% if config.web.spider_distance != 0 %}
          {{ warn("Running nuclei with spider enabled is generally not recommended. Consider removing 'spider' preset.") }}
        {% endif %}
    ```

Category: nuclei

Modules: [0]("")

## **nuclei-technology**

Run nuclei scans against all discovered targets, running templates which match discovered technologies

??? note "`nuclei-technology.yml`"
    ```yaml title="~/.bbot/presets/nuclei/nuclei-technology.yml"
    description: Run nuclei scans against all discovered targets, running templates which match discovered technologies
    
    modules:
      - http
      - nuclei
    
    config:
      modules:
        nuclei:
          mode: technology
          directory_only: True # Do not run nuclei on individual non-directory URLs. This is less unsafe to disable with technology mode.
    
    conditions:
      - |
        {% if config.web.spider_distance != 0 %}
          {{ warn("Running nuclei with spider enabled is generally not recommended. Consider removing 'spider' preset.") }}
        {% endif %}
    
    # Example for also running webbrute
    
    #include:
    #  - webbrute
    ```

Category: nuclei

Modules: [0]("")

## **paramminer**

Discover new web parameters via brute-force, and analyze them with additional modules

??? note "`paramminer.yml`"
    ```yaml title="~/.bbot/presets/web/paramminer.yml"
    description: Discover new web parameters via brute-force, and analyze them with additional modules
    
    flags:
      - web-paramminer
    
    modules:
      - http
      - reflected_parameters
      - hunt
    
    conditions:
      - |
        {% if config.web.spider_distance == 0 %}
          {{ warn("The paramminer preset works much better with spider enabled! Consider adding 'spider' or 'spider-heavy' preset.") }}
        {% endif %}
    ```

Category: web

Modules: [0]("")

## **paramminer-heavy**

Aggressive paramminer brute-force: enables 1-3 letter combination brute-force on GET parameters and case mutation (camelCase / Title-case variants) on case-sensitive backends. Significantly increases scan time.

??? note "`paramminer-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/paramminer-heavy.yml"
    description: "Aggressive paramminer brute-force: enables 1-3 letter combination brute-force on GET parameters and case mutation (camelCase / Title-case variants) on case-sensitive backends. Significantly increases scan time."
    
    include:
      - paramminer
    
    config:
      modules:
        paramminer_getparams:
          brute_short: True
          mutate_case: True
          recycle_words: True
        paramminer_headers:
          recycle_words: True
        paramminer_cookies:
          recycle_words: True
    ```

Category: web

Modules: [0]("")

## **spider**

Recursive web spider

??? note "`spider.yml`"
    ```yaml title="~/.bbot/presets/spider.yml"
    description: Recursive web spider
    
    modules:
      - http
    
    blacklist:
      # Prevent spider from invalidating sessions by logging out
      - "RE:/.*(sign|log)[_-]?out"
    
    config:
      web:
        # how many links to follow in a row
        spider_distance: 2
        # don't follow links whose directory depth is higher than 4
        spider_depth: 4
        # maximum number of links to follow per page
        spider_links_per_page: 25
    ```



Modules: [0]("")

## **spider-heavy**

Recursive web spider with more aggressive settings

??? note "`spider-heavy.yml`"
    ```yaml title="~/.bbot/presets/spider-heavy.yml"
    description: Recursive web spider with more aggressive settings
    
    include:
      - spider
      
    config:
      web:
        # how many links to follow in a row
        spider_distance: 4
        # don't follow links whose directory depth is higher than 6
        spider_depth: 6
        # maximum number of links to follow per page
        spider_links_per_page: 50
    ```



Modules: [0]("")

## **subdomain-enum**

Enumerate subdomains via APIs, brute-force

??? note "`subdomain-enum.yml`"
    ```yaml title="~/.bbot/presets/subdomain-enum.yml"
    description: Enumerate subdomains via APIs, brute-force
    
    flags:
      # enable every module with the subdomain-enum flag
      - subdomain-enum
    
    output_modules:
      # output unique subdomains to TXT file
      - subdomains
    
    config:
      dns:
        brute_threads: 1000
      # put your API keys here
      # modules:
      #   github_codesearch:
      #     api_key: ""
      #   chaos:
      #     api_key: ""
      #   securitytrails:
      #     api_key: ""
    ```



Modules: [0]("")

## **tech-detect**

Detect technologies via Nuclei, FingerprintX, and favicon hashes

??? note "`tech-detect.yml`"
    ```yaml title="~/.bbot/presets/tech-detect.yml"
    description: Detect technologies via Nuclei, FingerprintX, and favicon hashes
    
    modules:
      - nuclei
      - fingerprintx
      - favicon
    
    config:
      modules:
        nuclei:
          tags: tech
    ```



Modules: [0]("")

## **virtualhost**

Virtual host discovery: subdomain brute-force and mutations against the target host's Host header / SNI.

??? note "`virtualhost.yml`"
    ```yaml title="~/.bbot/presets/web/virtualhost.yml"
    description: "Virtual host discovery: subdomain brute-force and mutations against the target host's Host header / SNI."
    
    modules:
      - virtualhost
    ```

Category: web

Modules: [0]("")

## **virtualhost-heavy**

Aggressive virtual host discovery: everything in virtualhost, plus special-host probing, certificate SAN extraction, and wordcloud-driven candidate testing.

??? note "`virtualhost-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/virtualhost-heavy.yml"
    description: "Aggressive virtual host discovery: everything in virtualhost, plus special-host probing, certificate SAN extraction, and wordcloud-driven candidate testing."
    
    include:
      - virtualhost
    
    config:
      modules:
        virtualhost:
          special_hosts: True
          certificate_sans: True
          wordcloud_check: True
    ```

Category: web

Modules: [0]("")

## **waf-bypass**

WAF bypass detection with subdomain enumeration

??? note "`waf-bypass.yml`"
    ```yaml title="~/.bbot/presets/waf-bypass.yml"
    description: WAF bypass detection with subdomain enumeration
    
    flags:
      # enable subdomain enumeration to find potential bypass targets
      - subdomain-enum
    
    modules:
      # explicitly enable the waf_bypass module for detection
      - waf_bypass
      # ensure http is enabled for web probing
      - http
    
    config:
      # waf_bypass module configuration
      modules:
        waf_bypass:
          similarity_threshold: 0.90
          search_ip_neighbors: true
          neighbor_cidr: 28
    ```



Modules: [0]("")

## **wayback**

Discover URLs and interesting archived files via the Wayback Machine

??? note "`wayback.yml`"
    ```yaml title="~/.bbot/presets/wayback.yml"
    description: Discover URLs and interesting archived files via the Wayback Machine
    
    include:
      - subdomain-enum
    
    modules:
      - wayback
    
    config:
      modules:
        wayback:
          urls: True
    ```



Modules: [0]("")

## **wayback-heavy**

Full Wayback Machine integration - URL discovery, parameter extraction, archived page retrieval, and interesting file detection

??? note "`wayback-heavy.yml`"
    ```yaml title="~/.bbot/presets/wayback-heavy.yml"
    description: Full Wayback Machine integration - URL discovery, parameter extraction, archived page retrieval, and interesting file detection
    
    include:
      - subdomain-enum
    
    modules:
      - wayback
      - badsecrets
    
    config:
      modules:
        wayback:
          urls: True
          parameters: True
          archive: True
    ```



Modules: [0]("")

## **web**

Quick web scan

??? note "`web.yml`"
    ```yaml title="~/.bbot/presets/web.yml"
    description: Quick web scan
    
    include:
      - iis-shortnames
    
    flags:
      - web
    ```



Modules: [0]("")

## **web-heavy**

Aggressive web scan

??? note "`web-heavy.yml`"
    ```yaml title="~/.bbot/presets/web-heavy.yml"
    description: Aggressive web scan
    
    include:
      # include the web preset
      - web
    
    flags:
      - web-heavy
    ```



Modules: [0]("")

## **web-screenshots**

Take screenshots of webpages

??? note "`web-screenshots.yml`"
    ```yaml title="~/.bbot/presets/web-screenshots.yml"
    description: Take screenshots of webpages
    
    flags:
      - web-screenshots
    
    config:
      web:
        # screenshots are taken with a real browser, which is off by default
        enable_browser: true
      modules:
        screenshot:
          # folder to save web screenshots to (default is inside ~/.bbot/scans/scan_name)
          output_path: ""
          # whether to take screenshots of social media pages
          social: True
    ```



Modules: [0]("")

## **webbrute**

Basic web directory brute-force (surface-level directories only)

??? note "`webbrute.yml`"
    ```yaml title="~/.bbot/presets/web/webbrute.yml"
    description: Basic web directory brute-force (surface-level directories only)
    
    include:
      - iis-shortnames
    
    modules:
      - webbrute
    
    config:
      modules:
        webbrute:
          # wordlist size = 1000
          lines: 1000
    ```

Category: web

Modules: [0]("")

## **webbrute-heavy**

Recursive web directory brute-force (aggressive)

??? note "`webbrute-heavy.yml`"
    ```yaml title="~/.bbot/presets/web/webbrute-heavy.yml"
    description: Recursive web directory brute-force (aggressive)
    
    include:
      - spider
    
    flags:
      - iis-shortnames
    
    modules:
      - webbrute
      - wayback
    
    config:
      modules:
        iis_shortnames:
          # we exploit the shortnames vulnerability to produce URL_HINTs which are consumed by webbrute_shortnames
          detect_only: False
        webbrute:
          avoid_wafs: False
          max_depth: 3
          lines: 5000
          extensions:
            - php
            - asp
            - aspx
            - ashx
            - asmx
            - jsp
            - jspx
            - cfm
            - zip
            - conf
            - config
            - xml
            - json
            - yml
            - yaml
        # emit URLs from wayback
        wayback:
          urls: True
    ```

Category: web

Modules: [0]("")

## **xss-max**

Maximum XSS: DOMino and CodeQL test every page in the browser, lightfuzz fuzzes every parameter for XSS (GET parameters retried as POST), and the rendered DOM and unpacked JavaScript feed parameter and link discovery. Also hunts the JavaScript for verified secrets and vulnerable libraries.

??? note "`xss-max.yml`"
    ```yaml title="~/.bbot/presets/web/xss-max.yml"
    description: "Maximum XSS: DOMino and CodeQL test every page in the browser, lightfuzz fuzzes every parameter for XSS (GET parameters retried as POST), and the rendered DOM and unpacked JavaScript feed parameter and link discovery. Also hunts the JavaScript for verified secrets and vulnerable libraries."
    
    include:
      - domino-heavy
      - codeql-heavy
      - lightfuzz-xss
      - js-audit
    
    modules:
      # the DOM after scripts run, so excavate finds parameters and links that only exist then
      - browser_dom
      # flags parameter names commonly used for XSS
      - hunt
    
    config:
      modules:
        trufflehog:
          only_verified: true
        wayback:
          # archived parameters, for lightfuzz to try
          parameters: true
          # but not archived copies of dead pages, which are slow to fetch and carry archive.org's own scripts
          archive: false
    ```

Category: web

Modules: [0]("")
<!-- END BBOT PRESET YAML -->

## Table of Default Presets

Here is a the same data, but in a table:

<!-- BBOT PRESETS -->
| Preset             | Category   | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | # Modules   | Modules                                                                                                                                                                  |
|--------------------|------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| baddns             |            | Check for subdomain takeovers and other DNS issues.                                                                                                                                                                                                                                                                                                                                                                                                                                                     | 1           | baddns                                                                                                                                                                   |
| baddns-heavy       |            | Run all baddns modules and submodules.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | 3           | baddns, baddns_direct, baddns_zone                                                                                                                                       |
| cloud-enum         |            | Enumerate cloud resources such as storage buckets, etc.                                                                                                                                                                                                                                                                                                                                                                                                                                                 | 0           |                                                                                                                                                                          |
| code-enum          |            | Enumerate Git repositories, Docker images, etc.                                                                                                                                                                                                                                                                                                                                                                                                                                                         | 0           |                                                                                                                                                                          |
| codeql             | web        | Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and skip scripts from out-of-scope hosts.                                                                                                                                                                                                                                                                                                                                                                       | 2           | codeql, http                                                                                                                                                             |
| codeql-heavy       | web        | Discover client-side web vulnerabilities using CodeQL. Limit to "error" and "warning" level findings, and include scripts from out-of-scope hosts.                                                                                                                                                                                                                                                                                                                                                      | 2           | codeql, http                                                                                                                                                             |
| codeql-light       | web        | Discover client-side web vulnerabilities using CodeQL. Limit to "error" level findings, and only analyze the page itself, not the scripts it loads.                                                                                                                                                                                                                                                                                                                                                     | 2           | codeql, http                                                                                                                                                             |
| domino             | web        | Run domino with all but the most benign rules, utilize the spider to find additional endpoints                                                                                                                                                                                                                                                                                                                                                                                                          | 2           | domino, http                                                                                                                                                             |
| domino-heavy       | web        | Run domino with all rules on a target, and use spider and wayback to find as many endpoints as possible                                                                                                                                                                                                                                                                                                                                                                                                 | 3           | domino, http, wayback                                                                                                                                                    |
| domino-light       | web        | Run domino with a minimal set of rules to only alert on confirmed vulnerabilities                                                                                                                                                                                                                                                                                                                                                                                                                       | 2           | domino, http                                                                                                                                                             |
| dotnet-audit       | web        | Comprehensive scan for all IIS/.NET specific modules and module settings                                                                                                                                                                                                                                                                                                                                                                                                                                | 8           | ajaxpro, aspnet_bin_exposure, badsecrets, dotnetnuke, http, telerik, webbrute, webbrute_shortnames                                                                       |
| email-enum         |            | Enumerate email addresses from APIs, web crawling, etc.                                                                                                                                                                                                                                                                                                                                                                                                                                                 | 0           |                                                                                                                                                                          |
| fast               |            | Scan only the provided targets as fast as possible - no extra discovery                                                                                                                                                                                                                                                                                                                                                                                                                                 | 0           |                                                                                                                                                                          |
| iis-shortnames     | web        | Recursively enumerate IIS shortnames                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | 0           |                                                                                                                                                                          |
| js-audit           | web        | Hunt for leaked credentials and vulnerable libraries in client-side JavaScript                                                                                                                                                                                                                                                                                                                                                                                                                          | 7           | badsecrets, http, js_unpacker, retirejs, robots, trufflehog, wayback                                                                                                     |
| kitchen-sink       |            | Everything everywhere all at once                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | 11          | access_bypass, baddns, baddns_direct, baddns_zone, codeql, domino, http, hunt, reflected_parameters, wayback, webbrute                                                   |
| lightfuzz          | web        | Default fuzzing: all 9 submodules (cmdi, crypto, path, serial, sqli, ssti, xss, esi, ssrf) plus companion modules (badsecrets, hunt, reflected_parameters). POST fuzzing disabled but try_post_as_get enabled, so POST params are retested as GET. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it.                                                                                                     | 6           | badsecrets, http, hunt, lightfuzz, nowafpls, reflected_parameters                                                                                                        |
| lightfuzz-heavy    | web        | Aggressive fuzzing: everything in lightfuzz, plus paramminer brute-force parameter discovery (headers, GET params, cookies), POST request fuzzing enabled, try_get_as_post enabled (GET params retested as POST), and robots.txt parsing. On WAF-tagged hosts, only request-body parameters are fuzzed, and only if the WAF doesn't block them or nowafpls body padding gets them past it.                                                                                                              | 8           | badsecrets, http, hunt, lightfuzz, nowafpls, reflected_parameters, robots, wayback                                                                                       |
| lightfuzz-light    | web        | Minimal fuzzing: only path traversal, SQLi, and XSS submodules. No POST requests. No companion modules. Safest option for running alongside larger scans with minimal overhead.                                                                                                                                                                                                                                                                                                                         | 2           | http, lightfuzz                                                                                                                                                          |
| lightfuzz-max      | web        | Maximum fuzzing: everything in lightfuzz-heavy, plus the heavy paramminer variant (1-3 letter brute-force on GET params, case mutation on case-sensitive backends, recycle_words on all paramminer modules), WAF targets are no longer skipped, each unique parameter-value pair is fuzzed individually (no collapsing), common headers like X-Forwarded-For are fuzzed even if not observed, and potential parameters are speculated from JSON/XML response bodies. Significantly increases scan time. | 8           | badsecrets, http, hunt, lightfuzz, nowafpls, reflected_parameters, robots, wayback                                                                                       |
| lightfuzz-xss      | web        | XSS-only: enables only the xss submodule with paramminer_getparams and reflected_parameters. POST fuzzing enabled and try_get_as_post retests every discovered GET parameter as POST, so the nowafpls body-padding bypass gets a chance on WAF-tagged targets (a padded-POST XSS is triggerable from an attacker-controlled form).                                                                                                                                                                      | 5           | http, lightfuzz, nowafpls, paramminer_getparams, reflected_parameters                                                                                                    |
| nuclei             | nuclei     | Run nuclei scans against all discovered targets                                                                                                                                                                                                                                                                                                                                                                                                                                                         | 2           | http, nuclei                                                                                                                                                             |
| nuclei-budget      | nuclei     | Run nuclei scans against all discovered targets, using budget mode to look for low hanging fruit with greatly reduced number of requests                                                                                                                                                                                                                                                                                                                                                                | 2           | http, nuclei                                                                                                                                                             |
| nuclei-heavy       | nuclei     | Run nuclei scans against all discovered targets, allowing for spidering, against ALL URLs, and with additional discovery modules.                                                                                                                                                                                                                                                                                                                                                                       | 5           | http, nuclei, robots, urlscan, wayback                                                                                                                                   |
| nuclei-new         | nuclei     | Run nuclei scans against all discovered targets, using only the templates added in the latest nuclei-templates release                                                                                                                                                                                                                                                                                                                                                                                  | 2           | http, nuclei                                                                                                                                                             |
| nuclei-recommended | nuclei     | Run nuclei scans against all discovered targets, using ProjectDiscovery's curated "recommended" template profile                                                                                                                                                                                                                                                                                                                                                                                        | 2           | http, nuclei                                                                                                                                                             |
| nuclei-technology  | nuclei     | Run nuclei scans against all discovered targets, running templates which match discovered technologies                                                                                                                                                                                                                                                                                                                                                                                                  | 2           | http, nuclei                                                                                                                                                             |
| paramminer         | web        | Discover new web parameters via brute-force, and analyze them with additional modules                                                                                                                                                                                                                                                                                                                                                                                                                   | 3           | http, hunt, reflected_parameters                                                                                                                                         |
| paramminer-heavy   | web        | Aggressive paramminer brute-force: enables 1-3 letter combination brute-force on GET parameters and case mutation (camelCase / Title-case variants) on case-sensitive backends. Significantly increases scan time.                                                                                                                                                                                                                                                                                      | 3           | http, hunt, reflected_parameters                                                                                                                                         |
| spider             |            | Recursive web spider                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | 1           | http                                                                                                                                                                     |
| spider-heavy       |            | Recursive web spider with more aggressive settings                                                                                                                                                                                                                                                                                                                                                                                                                                                      | 1           | http                                                                                                                                                                     |
| subdomain-enum     |            | Enumerate subdomains via APIs, brute-force                                                                                                                                                                                                                                                                                                                                                                                                                                                              | 0           |                                                                                                                                                                          |
| tech-detect        |            | Detect technologies via Nuclei, FingerprintX, and favicon hashes                                                                                                                                                                                                                                                                                                                                                                                                                                        | 3           | favicon, fingerprintx, nuclei                                                                                                                                            |
| virtualhost        | web        | Virtual host discovery: subdomain brute-force and mutations against the target host's Host header / SNI.                                                                                                                                                                                                                                                                                                                                                                                                | 1           | virtualhost                                                                                                                                                              |
| virtualhost-heavy  | web        | Aggressive virtual host discovery: everything in virtualhost, plus special-host probing, certificate SAN extraction, and wordcloud-driven candidate testing.                                                                                                                                                                                                                                                                                                                                            | 1           | virtualhost                                                                                                                                                              |
| waf-bypass         |            | WAF bypass detection with subdomain enumeration                                                                                                                                                                                                                                                                                                                                                                                                                                                         | 2           | http, waf_bypass                                                                                                                                                         |
| wayback            |            | Discover URLs and interesting archived files via the Wayback Machine                                                                                                                                                                                                                                                                                                                                                                                                                                    | 1           | wayback                                                                                                                                                                  |
| wayback-heavy      |            | Full Wayback Machine integration - URL discovery, parameter extraction, archived page retrieval, and interesting file detection                                                                                                                                                                                                                                                                                                                                                                         | 2           | badsecrets, wayback                                                                                                                                                      |
| web                |            | Quick web scan                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | 0           |                                                                                                                                                                          |
| web-heavy          |            | Aggressive web scan                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | 0           |                                                                                                                                                                          |
| web-screenshots    |            | Take screenshots of webpages                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | 0           |                                                                                                                                                                          |
| webbrute           | web        | Basic web directory brute-force (surface-level directories only)                                                                                                                                                                                                                                                                                                                                                                                                                                        | 1           | webbrute                                                                                                                                                                 |
| webbrute-heavy     | web        | Recursive web directory brute-force (aggressive)                                                                                                                                                                                                                                                                                                                                                                                                                                                        | 3           | http, wayback, webbrute                                                                                                                                                  |
| xss-max            | web        | Maximum XSS: DOMino and CodeQL test every page in the browser, lightfuzz fuzzes every parameter for XSS (GET parameters retried as POST), and the rendered DOM and unpacked JavaScript feed parameter and link discovery. Also hunts the JavaScript for verified secrets and vulnerable libraries.                                                                                                                                                                                                      | 15          | badsecrets, browser_dom, codeql, domino, http, hunt, js_unpacker, lightfuzz, nowafpls, paramminer_getparams, reflected_parameters, retirejs, robots, trufflehog, wayback |
<!-- END BBOT PRESETS -->
