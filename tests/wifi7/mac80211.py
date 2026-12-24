#!/usr/bin/env python3
"""Run the backport's queue accounting and link reporting branches with host stubs."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SUBSYS = Path(__file__).resolve().parents[2] / 'package/kernel/mac80211/patches/subsys'


def hunk(number, file, marker):
    """Select a post-image hunk by filename and context, including unchanged lines."""
    patch, = SUBSYS.glob(f'{number}-*.patch')
    part = patch.read_text().split(f'+++ b/net/mac80211/{file}\n', 1)[1].split('\n--- ', 1)[0]
    match, = (h for h in part.split('\n@@ ') if marker in h)
    return '\n'.join(line[1:] for line in match.splitlines()[1:] if line[:1] in (' ', '+'))


def compile_run(program):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / 'check'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-o', binary, '-x', 'c', '-'],
                       input=program, text=True, check=True, cwd=tmp)
        subprocess.run([binary], check=True, cwd=tmp)


class Mac80211(unittest.TestCase):
    def test_mld_rate_sources_and_station_airtime(self):
        patch, = SUBSYS.glob('701-*.patch')
        post = '\n'.join(line[1:] for line in patch.read_text().splitlines()
                         if line.startswith((' ', '+')) and not line.startswith('+++'))
        # Run the actual initializers and branches; omit unrelated BSS, signal,
        # traffic and per-TID accounting that isn't in the patch.
        start = post[post.index('static bool\n'):post.index('for_each_valid_link')]
        idle = post[post.index('/* Track inactivity'):post.index('if (link_sinfo->filled & BIT_ULL(NL80211_STA_INFO_BSS_PARAM)')]
        rates = post[post.index('/* Compare against'):post.index('init++;')]
        compile_run(r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint64_t u64;
#define BIT_ULL(x) (1ULL << (x))
enum {NL80211_STA_INFO_INACTIVE_TIME=1,NL80211_STA_INFO_TX_BITRATE,
      NL80211_STA_INFO_RX_BITRATE,NL80211_STA_INFO_TX_DURATION=33,NL80211_STA_INFO_RX_DURATION};
#define RX BIT_ULL(NL80211_STA_INFO_RX_BITRATE)
#define TX BIT_ULL(NL80211_STA_INFO_TX_BITRATE)
#define IDLE BIT_ULL(NL80211_STA_INFO_INACTIVE_TIME)
#define TXTIME BIT_ULL(NL80211_STA_INFO_TX_DURATION)
#define RXTIME BIT_ULL(NL80211_STA_INFO_RX_DURATION)
#define FIELDS u64 filled, tx_duration, rx_duration; unsigned inactive_time,txrate,rxrate
struct link_station_info { FIELDS; };
struct station_info { FIELDS; int signal; struct link_station_info *links[3]; };
@START@
    (void)init;
    for (link_id=0; link_id<3; link_id++) {
        link_sinfo=sinfo->links[link_id];
        if (!link_sinfo) continue;
        @IDLE@
        @RATES@
    }
}
int main(void)
{
    struct link_station_info a={.filled=IDLE|TX|RX|TXTIME|RXTIME,.inactive_time=10460,
        .txrate=60,.rxrate=1720,.tx_duration=7541612,.rx_duration=9};
    struct link_station_info b={.filled=a.filled,.inactive_time=40,
        .txrate=12009,.rxrate=9608,.tx_duration=7541612,.rx_duration=9};
    struct station_info out={.filled=TXTIME|RXTIME,.tx_duration=7541612,.rx_duration=9,.links={&a,&b}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==12009 && out.rxrate==9608 && out.inactive_time==40);
    assert(out.tx_duration==7541612 && out.rx_duration==9 && out.filled==a.filled);

    /* Not a max-rate rule. Keep a valid rate if the busiest link lacks it. */
    a.inactive_time=1;
    out=(struct station_info){.links={&b,NULL,&a}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==60 && out.rxrate==1720 && out.inactive_time==1);
    assert(out.tx_duration==15083224 && out.rx_duration==18);
    a.filled=IDLE|RX;
    out=(struct station_info){.links={&a,&b}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==12009 && out.rxrate==1720);
    a.filled=TX|RX; /* missing time must not beat a known sample */
    out=(struct station_info){.links={&a,&b}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==12009 && out.rxrate==9608);
    a.inactive_time=b.inactive_time; a.filled=IDLE|TX|RX;
    out=(struct station_info){.links={&a,&b}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==60 && out.rxrate==1720);
    a.filled=IDLE;
    out=(struct station_info){.filled=TX,.txrate=42,.links={&a}};
    cfg80211_sta_set_mld_sinfo(&out);
    assert(out.txrate==42 && out.filled==(IDLE|TX));
}
""".replace('@START@', start).replace('@IDLE@', idle).replace('@RATES@', rates))

    def test_airtime_follows_txq_on_both_completion_paths(self):
        tx = hunk(320, 'tx.c', 'encap_out:')
        charge = tx[tx.index('info->tx_time_mc ='):tx.index('info->tx_time_mc);') + len('info->tx_time_mc);')]
        returns = []
        for marker in ('static void ieee80211_report_used_skb', 'void ieee80211_tx_status_ext'):
            status = hunk(320, 'status.c', marker)
            start = status.index('bool mcast') if 'bool mcast' in status else status.index('ieee80211_sta_update')
            returns.append(status[start:status.index(');', status.index('ieee80211_sta_update')) + 2])
        compile_run(r'''
#include <stdbool.h>
#include <assert.h>
#define IEEE80211_SKB_CB(s) (info)
#define skb_get_queue_mapping(s) ((s)->ac)
#define skb_set_queue_mapping(s,n) ((s)->ac = (n))
static int pending[5];
static void ieee80211_sta_update_pending_airtime(int local, int sta, int ac, int t, bool done, bool mc) {
    (void)local;
    (void)sta;
    assert(ac >= 0 && ac < 4);
    pending[mc ? 4 : ac] += done ? -t : t;
}
static void cycle(int q, int prior, int peer, int resolved, int path) {
    struct { int sta, ac; } tx = {resolved, 0}, queue = {peer, q}, *txq = &queue;
    struct { bool tx_time_mc; } cb = {peer != 0}, *info = &cb;
    struct { int ac; } packet = {prior}, *skb = &packet;
    int local = 0, sta = peer, airtime = 16, tx_time_est = 16;
    @CHARGE@
    assert(pending[peer ? q : 4] == 16);
    if (path) { @RETURN0@ } else { @RETURN1@ }
    for (int i = 0; i < 5; i++) assert(pending[i] == 0);
}
int main(void) {
    for (int q = 0; q < 4; q++)
        for (int prior = 0; prior < 4; prior++)
            for (int flags = 0; flags < 8; flags++)
                cycle(q, prior, flags & 1, flags & 2, flags & 4);
}
'''.replace('@CHARGE@', charge).replace('@RETURN0@', returns[0]).replace('@RETURN1@', returns[1]))

    def test_non_mld_station_reports_link_without_mld_address(self):
        info = hunk(380, 'sta_info.c', 'sta_set_sinfo')
        branch = info.split('int link_id;', 1)[1].split('/* assign valid links', 1)[0]
        compile_run(r'''
#include <assert.h>
#include <stdbool.h>
#define ether_addr_copy(d,s) ((d) = (s))
static void check(int link, bool mlo) {
    struct { struct { bool mlo; } sta; struct { int link_id; } deflink; int addr; }
        station = {{mlo}, {link}, 42}, *sta = &station;
    struct { bool mlo_params_valid; int assoc_link_id, mld_addr; } out = {0}, *sinfo = &out;
    @REPORT@
    assert(out.mlo_params_valid && out.assoc_link_id == link);
    assert(out.mld_addr == (mlo ? 42 : 0));
}
int main(void) {
    check(0, false);
    check(1, false);
    check(1, true);
}
'''.replace('@REPORT@', branch))


if __name__ == '__main__':
    unittest.main()
