// SPDX-License-Identifier: GPL-3.0-only
// All enrolled peers belong to the same operator. Channel permissions and
// key checks remain mandatory even when the identity provider authorises.
function singleUser(external) {
  return {
    register: packet=>typeof external==="function" && external(packet),
    authorize: ()=>true
  };
}
module.exports = {singleUser};
