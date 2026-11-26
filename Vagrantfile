
# SNA-12 VirtualBox lab blueprint
# Do not run alongside the existing lab: IPs would conflict.

create_lab = ENV.fetch("SNA12_CREATE_VMS", "0") == "1"

lab_nodes = [
  ["admin-ws", "10.10.10.10",  "bento/ubuntu-24.04", 2048],
  ["gateway",  "10.10.10.20",  "bento/ubuntu-24.04", 1536],
  ["idp",      "10.10.10.30",  "bento/rockylinux-9", 4096],
  ["web01",    "10.10.10.101", "bento/ubuntu-24.04", 1024],
  ["db01",     "10.10.10.102", "bento/ubuntu-24.04", 1024],
  ["files01",  "10.10.10.103", "bento/ubuntu-24.04", 1024]
]

Vagrant.configure("2") do |config|
  config.vm.box_check_update = false
  config.vm.synced_folder ".", "/vagrant", disabled: true

  lab_nodes.each do |name, ip, box, memory|
    config.vm.define name, autostart: create_lab do |machine|
      machine.vm.box = box
      machine.vm.hostname = (
        name == "idp" ? "idp.aegis.test" : name
      )
      machine.vm.network "private_network", ip: ip

      machine.vm.provider "virtualbox" do |vb|
        vb.name = "sna12-vagrant-#{name}"
        vb.memory = memory
        vb.cpus = (name == "idp" ? 2 : 1)
      end
    end
  end
end
