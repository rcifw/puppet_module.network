# == Definition: network::rule
#
# Configures /etc/sysconfig/networking-scripts/rule-$name on RHEL
#
# === Parameters:
#
#   $iprule - required
#
# === Actions:
#
# On RHEL
# Deploys /etc/sysconfig/networking-scripts/rule-$name and /etc/sysconfig/networking-scripts/rule6-$name
#
# On Debian
# Deploys 2 files, 1 under /etc/network/if-up.d and 1 in /etc/network/if-down.d
#
# === Sample Usage:
#
#   network::rule { 'eth0':
#     iprule => ['from 192.168.22.0/24 lookup vlan22', ],
#   }
#
# === Authors:
#
# Marcus Furlong <furlongm@gmail.com>
#

define network::rule (
  Array[String] $iprule,
  String $interface = $name,
  Optional[Array] $family    = [],
  Enum['present','absent'] $ensure    = 'present',
  Integer $nm_rule_index_base = 500,
) {
  include ::network

  case $facts['os']['family'] {
    'RedHat': {
      if $network::params::nm_keyfile {
        # A keyfile holds its rules itself: they can only be added to a
        # connection this module manages. The reload is done by the interface.
        if defined(Network::Interface[$interface]) {
          if $ensure == 'present' {
            concat::fragment { "nm-keyfile-rule-${name}":
              target  => "${network::params::nm_keyfile_dir}/${interface}.nmconnection",
              content => template('network/rule-RedHat-keyfile.erb'),
              order   => '45',
            }
          }
        } else {
          notify { "network::rule[${name}]: rules not applied, ${interface} is not managed with network::interface (declare it first: on RHEL >= 10 rules live in the connection profile)":
            loglevel => warning,
          }
        }
      } else {
        file { "rule-${interface}":
          ensure  => present,
          owner   => root,
          group   => root,
          mode    => '0644',
          path    => "/etc/sysconfig/network-scripts/rule-${interface}",
          content => template('network/rule-RedHat.erb'),
          notify  => $network::manage_config_file_notify,
        }
        file { "rule6-${interface}":
          ensure  => present,
          owner   => root,
          group   => root,
          mode    => '0644',
          path    => "/etc/sysconfig/network-scripts/rule6-${interface}",
          content => template('network/rule6-RedHat.erb'),
          notify  => $network::manage_config_file_notify,
        }
      }
    }
    'Suse': {
      file { "ifrule-${interface}":
        ensure  => present,
        owner   => root,
        group   => root,
        mode    => '0644',
        path    => "/etc/sysconfig/network/ifrule-${interface}",
        content => template('network/rule-RedHat.erb'),
        notify  => $network::manage_config_file_notify,
      }
    }
    'Debian': {
      file { "ruleup-${name}":
        ensure  => $ensure,
        mode    => '0755',
        owner   => 'root',
        group   => 'root',
        path    => "/etc/network/if-up.d/z90-rule-${name}",
        content => template('network/rule_up-Debian.erb'),
        notify  => $network::manage_config_file_notify,
      }
      file { "ruledown-${name}":
        ensure  => $ensure,
        mode    => '0755',
        owner   => 'root',
        group   => 'root',
        path    => "/etc/network/if-down.d/z90-rule-${name}",
        content => template('network/rule_down-Debian.erb'),
        notify  => $network::manage_config_file_notify,
      }
    }
    default: { fail('Operating system not supported')  }
  }
} # define network::rule
