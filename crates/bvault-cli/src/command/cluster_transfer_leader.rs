use clap::Parser;
use derive_more::Deref;

use crate::{
    command::{self, CommandExecutor},
    errors::RvError,
};

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = "Hand cluster leadership to a specific node",
    long_about = r#"Transfers Raft leadership from the current leader to the node you name,
instead of letting the cluster pick one at random as `cluster failover` does.
Useful before maintenance on the leader, or to keep the leader in a preferred
site.

This command must be run against the current leader node; a follower refuses
it. The target must be a voting member (see `bvault cluster members`): a
learner, a removed node or this node itself is refused. A transfer is a
request, so a target that is unreachable or whose log is behind ignores it,
and the command then fails and leadership stays where it was.

The command needs the `sys/cluster/transfer-leader` capability and the v2 API.

Make node 2 the leader:

  $ bvault cluster transfer-leader --node-id 2"#
)]
pub struct ClusterTransferLeader {
    #[deref]
    #[command(flatten, next_help_heading = "HTTP Options")]
    http_options: command::HttpOptions,

    /// The ID of the node that should become the leader.
    #[arg(long, value_name = "int")]
    node_id: u64,
}

impl CommandExecutor for ClusterTransferLeader {
    #[inline]
    fn main(&self) -> Result<(), RvError> {
        let client = self.client()?;
        let sys = client.sys();

        let ret = sys.cluster_transfer_leader(self.node_id)?;
        if ret.response_status == 200 || ret.response_status == 204 {
            println!("Leadership transferred to node {}.", self.node_id);
            Ok(())
        } else {
            ret.print_debug_info();
            Err(RvError::ErrString(format!("leadership was not transferred to node {}", self.node_id)))
        }
    }
}
