use clap::{Parser, Subcommand};
use sysexits::ExitCode;

use super::{
    cluster_discover, cluster_failover, cluster_health, cluster_leader, cluster_leave, cluster_members,
    cluster_remove_node, cluster_status, cluster_transfer_leader,
};
use crate::{command::CommandExecutor, EXIT_CODE_INSUFFICIENT_PARAMS};

#[derive(Parser)]
#[command(
    author,
    version,
    about = "Manage the BastionVault cluster",
    long_about = r#"This command groups subcommands for inspecting and managing a BastionVault
cluster running with the hiqlite storage backend.

Show the cluster summary and a table of the Raft members (role, state and
which one answered); json and yaml print the server's payload unchanged. The
command exits non-zero when the server cannot be reached or answers with an
error:

  $ bvault cluster status

Probe /sys/health on every node (no token is sent) and print one row per node;
the command exits non-zero when any node is unhealthy or unreachable:

  $ bvault cluster health --address https://vault-1.example:8200

Check a single node (exit status usable as a container or load-balancer probe):

  $ bvault health

Show which node is the current leader:

  $ bvault cluster leader

List all cluster members:

  $ bvault cluster members

Remove a failed node from the cluster:

  $ bvault cluster remove-node --node-id 3

Hand leadership to a specific node (run against the current leader):

  $ bvault cluster transfer-leader --node-id 2

Gracefully leave the cluster and shut down this node:

  $ bvault cluster leave"#
)]
pub struct Cluster {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    Status(cluster_status::ClusterStatus),
    Leader(cluster_leader::ClusterLeader),
    Members(cluster_members::ClusterMembers),
    Leave(cluster_leave::ClusterLeave),
    Failover(cluster_failover::ClusterFailover),
    #[command(name = "transfer-leader")]
    TransferLeader(cluster_transfer_leader::ClusterTransferLeader),
    #[command(name = "remove-node")]
    RemoveNode(cluster_remove_node::ClusterRemoveNode),
    Discover(cluster_discover::ClusterDiscover),
    Health(cluster_health::ClusterHealth),
}

impl Commands {
    pub fn execute(&mut self) -> ExitCode {
        match self {
            Commands::Status(status) => status.execute(),
            Commands::Leader(leader) => leader.execute(),
            Commands::Members(members) => members.execute(),
            Commands::Leave(leave) => leave.execute(),
            Commands::Failover(failover) => failover.execute(),
            Commands::TransferLeader(transfer) => transfer.execute(),
            Commands::RemoveNode(remove_node) => remove_node.execute(),
            Commands::Discover(discover) => discover.execute(),
            Commands::Health(health) => health.execute(),
        }
    }
}

impl Cluster {
    #[inline]
    pub fn execute(&mut self) -> ExitCode {
        if let Some(ref mut cmd) = &mut self.command {
            return cmd.execute();
        }

        EXIT_CODE_INSUFFICIENT_PARAMS
    }
}
