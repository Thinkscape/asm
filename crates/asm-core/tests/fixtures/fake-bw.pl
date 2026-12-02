#!/usr/bin/perl
use strict;
use warnings;
use IO::Socket::UNIX;
use JSON::PP qw(decode_json encode_json);
use Socket qw(SOCK_STREAM);

my $dir = $ENV{BITWARDENCLI_APPDATA_DIR} // die "no app data dir";
my $cmd = shift(@ARGV) // '';
sub event { open(my $f, '>>', "$dir/events.log") or return; print $f "$_[0]\n"; close $f; }
my $session = ('A' x 86) . '==';
my $session_file = "$dir/provider-key-present";
my $user = -e "$dir/other-user" ? 'different-user-id' : 'fixture-user-id';
my $identity = qq("serverUrl":"https://vault.example.invalid","userEmail":"me\@example.invalid","userId":"$user");
if ($cmd eq 'status') {
    print qq({$identity,"status":"locked"}), "\n";
    exit 0;
}
if ($cmd ne 'serve') { event($cmd); exit 0; }
my %opt = @ARGV;
my $path = $opt{'--hostname'} // '';
$path =~ s{^unix://}{} or exit 2;
unlink $path;
my $srv = IO::Socket::UNIX->new(Type => SOCK_STREAM, Local => $path, Listen => 8) or die "listen: $!";
event('serve');
event('session-attempt') if defined $ENV{BW_SESSION};
my $unlocked = ($ENV{BW_SESSION} // '') eq $session && -e $session_file;
my @stalled;
my @items;
my $ok = '{"success":true,"data":{}}';
my $unlock_ok = qq({"success":true,"data":{"object":"message","raw":"$session"}});
while (my $c = $srv->accept) {
    my $line = <$c>;
    next unless defined $line;
    my ($method, $p) = split / /, $line;
    my $len = 0;
    while (my $h = <$c>) {
        last if $h =~ /^\r?\n$/;
        $len = $1 if $h =~ /^content-length:\s*(\d+)/i;
    }
    my $body = '';
    read($c, $body, $len) if $len;
    my $r;
    if ($p eq '/status') {
        my $s = $unlocked ? 'unlocked' : 'locked';
        $r = qq({"success":true,"data":{"object":"template","template":{$identity,"status":"$s"}}});
    } elsif ($p eq '/unlock') {
        if ($body =~ /"password":"correct horse"/) {
            $unlocked = 1;
            open(my $key, '>', $session_file) or die "fixture session marker: $!";
            close($key);
            event('unlock');
            $r = $unlock_ok;
        }
        # Like bw 2026.2.0 against a real account: unlocked, but the response never comes.
        elsif ($body =~ /"password":"stalling horse"/) { $unlocked = 1; event('unlock'); push @stalled, $c; next; }
        else { event('unlock-failed'); $r = '{"success":false,"message":"Invalid master password."}'; }
    } elsif ($p eq '/lock') {
        unlink $session_file;
        $unlocked = 0; event('lock'); $r = $ok;
    } elsif (!$unlocked) {
        $r = '{"success":false,"message":"Vault is locked."}';
    } elsif ($p eq '/sync') {
        event('sync');
        $r = -e "$dir/reject-provider"
            ? '{"success":false,"message":"Syncing failed: Refresh Access token error"}'
            : $ok;
    } elsif ($p eq '/list/object/items') {
        $r = encode_json({success => JSON::PP::true, data => {object => 'list', data => \@items}});
    } elsif ($p eq '/list/object/collections') {
        $r = '{"success":true,"data":{"object":"list","data":[{"object":"collection","id":"c-1","name":"Team","organizationId":"o-1"}]}}';
    } elsif ($p eq '/object/template/item') {
        $r = '{"success":true,"data":{"object":"template","template":{"type":1,"login":{"uris":[]},"secureNote":{"type":0}}}}';
    } elsif ($method eq 'POST' && $p eq '/object/item') {
        my $item = decode_json($body);
        my $is_note = $item->{type} == 2 && ($item->{secureNote}{type} // -1) == 0
            && defined($item->{notes}) && !defined($item->{login});
        my $is_login = $item->{type} == 1 && defined($item->{login}{password})
            && !defined($item->{notes}) && !defined($item->{secureNote});
        if (!$is_note && !$is_login) {
            $r = '{"success":false,"message":"Invalid item fields."}';
        } else {
            $item->{id} = sprintf('%06x', @items + 1);
            push @items, $item;
            $r = encode_json({success => JSON::PP::true, data => $item});
        }
    } elsif ($p eq '/object/item/abcdef') {
        $r = '{"success":true,"data":{"type":1,"organizationId":"o-1","collectionIds":["c-1"],"login":{"password":"fixture-value"}}}';
    } elsif ($p =~ m{^/object/item/([0-9a-f]+)$} && (my ($item) = grep { $_->{id} eq $1 } @items)) {
        $r = encode_json({success => JSON::PP::true, data => $item});
    } else {
        $r = '{"success":false,"message":"Not found."}';
    }
    print $c "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . length($r) . "\r\nConnection: close\r\n\r\n" . $r;
    close $c;
}
