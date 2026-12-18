# Class: network::params
#
# Defines all the variables used in the module.
#
class network::params {

  # RHEL 10 removed the ifcfg-rh plugin (and /etc/sysconfig/network-scripts)
  # from NetworkManager: connections can only be described as keyfiles under
  # /etc/NetworkManager/system-connections.
  $nm_keyfile = $facts['os']['family'] == 'RedHat' and versioncmp($facts['os']['release']['major'], '10') >= 0

  $nm_keyfile_dir = '/etc/NetworkManager/system-connections'

  # Parses a keyfile without talking to the daemon; exits non zero when
  # NetworkManager would reject the profile. Used as validate_cmd so that a
  # broken profile never replaces a working one.
  $nm_keyfile_validate_cmd = "/bin/sh -c '/usr/bin/nmcli --offline connection modify connection.autoconnect-retries -1 < % > /dev/null'"

  $service_restart_exec = $facts['os']['family'] ? {
    'Debian'  => '/sbin/ifdown -a --force ; /sbin/ifup -a',
    'Solaris' => '/usr/sbin/svcadm restart svc:/network/physical:default',
    'RedHat'  => $facts['os']['release']['major'] ? {
      '8'     => 'nmcli connection reload',
      '9'     => 'nmcli connection reload',
      default => $nm_keyfile ? {
        true    => 'nmcli connection reload',
        default => 'service network restart',
      },
    },
    default   => 'service network restart',
  }

  $config_file_path = $facts['os']['family'] ? {
    'Debian' => '/etc/network/interfaces',
    'RedHat' => '/etc/sysconfig/network-scripts/ifcfg-eth0',
    'Suse'   => '/etc/sysconfig/network/ifcfg-eth0',
    default  => undef,
  }

  $config_file_mode = $facts['os']['family'] ? {
    default => '0644',
  }

  $config_file_owner = $facts['os']['family'] ? {
    default => 'root',
  }

  $config_file_group = $facts['os']['family'] ? {
    default => 'root',
  }

  $config_dir_path = $facts['os']['family'] ? {
    'Debian' => '/etc/network',
    'Redhat' => '/etc/sysconfig/network-scripts',
    'Suse'   => '/etc/sysconfig/network',
    default  => undef,
  }

  $package_name = $facts['os']['name'] ? {
    'Ubuntu' => 'ifupdown',
    default  => undef,
  }

  case $facts['os']['family'] {
    'Debian','RedHat','Amazon','Suse', 'Solaris': { }
    default: {
      fail("${facts['os']['name']} not supported.")
    }
  }
}
