# Sigma test fixtures

The files in `rules/` are unmodified copies of rules from
[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) at commit
[`9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072`](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072).
They are licensed under the Detection Rule License (DRL) 1.1, not under
Tracelume's Apache license; see [rules/LICENSE.md](rules/LICENSE.md). Each
rule's authors are named in its `author` field and below. The files in
`expected/` are the same rules converted to Tracelume's format and keep the
same license and attribution.

| Rule | Authors |
|---|---|
| [rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_failed_authentication.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_failed_authentication.yml) | Ivan Saakov, Nasreddine Bencherchali |
| [deprecated/other/generic_brute_force.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/deprecated/other/generic_brute_force.yml) | Aleksandr Akhremchik, oscd.community |
| [unsupported/linux/lnx_auth_susp_failed_logons_single_source.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/unsupported/linux/lnx_auth_susp_failed_logons_single_source.yml) | Florian Roth (Nextron Systems) |
| [rules-emerging-threats/2023/Exploits/CVE-2023-2283/lnx_sshd_exploit_cve_2023_2283_libssh_authentication_bypass.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules-emerging-threats/2023/Exploits/CVE-2023-2283/lnx_sshd_exploit_cve_2023_2283_libssh_authentication_bypass.yml) | Florian Roth (Nextron Systems) |
| [rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml) | Florian Roth (Nextron Systems) |
| [rules/web/product/apache/web_apache_segfault.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/product/apache/web_apache_segfault.yml) | Florian Roth (Nextron Systems) |
| [rules/web/webserver_generic/web_f5_tm_utility_bash_api_request.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_f5_tm_utility_bash_api_request.yml) | Nasreddine Bencherchali (Nextron Systems), Thurein Oo |
| [rules/web/webserver_generic/web_iis_tilt_shortname_scan.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_iis_tilt_shortname_scan.yml) | frack113 |
| [unsupported/web/web_multiple_susp_resp_codes_single_source.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/unsupported/web/web_multiple_susp_resp_codes_single_source.yml) | Thomas Patzke |
| [rules/web/webserver_generic/web_path_traversal_exploitation_attempt.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_path_traversal_exploitation_attempt.yml) | Subhash Popuri (@pbssubhash), Florian Roth (Nextron Systems), Thurein Oo, Nasreddine Bencherchali (Nextron Systems) |
| [rules/web/webserver_generic/web_source_code_enumeration.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_source_code_enumeration.yml) | James Ahearn |
| [rules/web/webserver_generic/web_sql_injection_in_access_logs.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_sql_injection_in_access_logs.yml) | Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank) |
| [rules/web/webserver_generic/web_ssti_in_access_logs.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_ssti_in_access_logs.yml) | Nasreddine Bencherchali (Nextron Systems) |
| [rules/web/webserver_generic/web_susp_useragents.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_susp_useragents.yml) | Nasreddine Bencherchali (Nextron Systems), Tim Shelton |
| [rules/web/webserver_generic/web_webshell_regeorg.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_webshell_regeorg.yml) | Cian Heasley |
| [rules/web/webserver_generic/web_win_webshells_in_access_logs.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_win_webshells_in_access_logs.yml) | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| [rules/web/webserver_generic/web_xss_in_access_logs.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/web/webserver_generic/web_xss_in_access_logs.yml) | Saw Win Naung, Nasreddine Bencherchali |
| [unsupported/windows/win_security_susp_failed_logons_single_source.yml](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/unsupported/windows/win_security_susp_failed_logons_single_source.yml) | Florian Roth (Nextron Systems) |

`expected/` is checked by the tests in `src/detect/sigma.rs`. After a
deliberate change to the converter, write it again and review the diff:

```bash
cd core && UPDATE_GOLDEN=1 cargo test sigma
```
