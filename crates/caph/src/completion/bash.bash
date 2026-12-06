# Caph Bash completion. Managed by caph; no external helpers needed.

_caph_complete()
{
    local cur="${COMP_WORDS[COMP_CWORD]-}" prev="${COMP_WORDS[COMP_CWORD-1]-}"
    local command="${COMP_WORDS[1]-}" words=''
    COMPREPLY=()

    if (( COMP_CWORD == 1 )); then
        words='run check reload upgrade status renew alert-test log-level reverseProxy proxy import-caddy completion version help --help --version -h -V'
    else
        case "$prev" in
            --config|-c|--binary)
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
                compopt -o filenames 2>/dev/null || :
                return 0
                ;;
            --listen|--from)
                words='80 443 8080 8443'
                ;;
            --to)
                return 0
                ;;
        esac
        if [[ ! $words ]]; then
            case "$command" in
                check) words='--config -c --offline' ;;
                upgrade) words='--config -c --binary' ;;
                run|reload|status|alert-test) words='--config -c' ;;
                log-level)
                    if (( COMP_CWORD == 2 )); then
                        words='error warn info debug'
                    else
                        words='--config -c'
                    fi
                    ;;
                renew)
                    if (( COMP_CWORD > 2 )); then words='--config -c'; fi
                    ;;
                reverseProxy|reverse-proxy|proxy) words='--listen --from --to' ;;
                completion)
                    if (( COMP_CWORD == 2 )); then words='bash install'; fi
                    ;;
                import-caddy)
                    if (( COMP_CWORD == 2 )); then
                        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
                        compopt -o filenames 2>/dev/null || :
                    fi
                    return 0
                    ;;
            esac
        fi
    fi
    if [[ $words ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$words" -- "$cur")
    fi
    return 0
}

complete -F _caph_complete caph
