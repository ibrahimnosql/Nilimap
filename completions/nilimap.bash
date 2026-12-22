# bash completion for nilimap
_nilimap() {
    local cur prev words cword
    _init_completion || return
    if [[ $cword -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "scan inspect rustscan ping cidr audit watch dns-wire dns http tls udp diff lab learn help" -- "$cur") )
        return
    fi
    case "${words[1]}" in
        scan|inspect|rustscan)
            COMPREPLY=( $(compgen -W "-a --addresses -p --ports -r --range --top --top-ports --preset -e --exclude-ports -x --exclude-addresses --targets-file --profile -b --batch-size -t --timeout --adaptive --shards --rate --tries --retries -u --ulimit --scan-order --banner --http-probe --tls-probe --ca --ipv4 --ipv6 --open-only -g --greppable --accessible --no-banner -c --config --format --json --out" -- "$cur") )
            ;;
        dns-wire)
            if [[ $prev == "--type" ]]; then
                COMPREPLY=( $(compgen -W "A AAAA TXT MX NS CNAME PTR SOA SRV CAA" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--port --type --timeout" -- "$cur") )
            fi
            ;;
        lab)
            COMPREPLY=( $(compgen -W "tcp udp http ws all" -- "$cur") )
            ;;
        learn)
            COMPREPLY=( $(compgen -W "tcp udp dns http tls ws cidr poll all" -- "$cur") )
            ;;
        *)
            case "$prev" in
                --format)
                    COMPREPLY=( $(compgen -W "table json csv md grep rustscan html xml" -- "$cur") )
                    ;;
                --profile)
                    COMPREPLY=( $(compgen -W "fast balanced thorough" -- "$cur") )
                    ;;
                --scan-order)
                    COMPREPLY=( $(compgen -W "serial random" -- "$cur") )
                    ;;
                *)
                    COMPREPLY=( $(compgen -W "--ca --timeout --count --interval --ports --data --no-verify" -- "$cur") )
                    ;;
            esac
            ;;
    esac
}
complete -F _nilimap nilimap
