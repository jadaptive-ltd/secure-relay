// SPDX-License-Identifier: GPL-3.0-only
// Only inserted into the disposable, offline emulator project.
    private val demoNode = Pin("demo",cloud,"demo","","both","Operations")
    private val demoWorkspace = Pin("workspace",cloud,"demo","","workspace","Operations")
    private val scene by lazy { requireNotNull(intent.getStringExtra("scene")) }
    private fun showScene() {
        val source = Detail("strong","ChatGPT via Operations","Request from")
        val destination = Detail("text","deploy@web.example.org","Destination")
        val rows = listOf(source,destination)
        val check = Detail("command","systemctl status nginx","Command")
        fun request(kind:String, details:List<Detail>, review:String?=null) =
            Task(demoNode,scene,kind,"",System.currentTimeMillis()+300000,details,review)
        when(scene) {
            "01-command" -> task=request("approval",rows+listOf(
                Detail("command","sudo systemctl restart nginx","Command"),
                Detail("warning-alert","Restarting the web server may briefly interrupt traffic.","Service restart")
            ),"ci-review")
            "02-input" -> {
                task=request("input",rows+listOf(
                    Detail("command","sudo nginx -t","Command"),
                    Detail("strong","Enter your sudo password.","Prompt")
                ))
                secret="example-only"
            }
            "03-host" -> task=request("approval",rows+listOf(
                Detail("info-alert","Compare this fingerprint with a trusted source before connecting.","New SSH host"),
                Detail("fingerprint","SHA256:Qy4r8Lw1iR6B2aY3rD4vZt8uJc7nPq5hXs0kF9eVmDA","ED25519 host key")
            ))
            "04-rule" -> task=request("approval",rows+listOf(check,
                Detail("strong","Where should this approval apply?")),"ci-allow")
            "05-workspace" -> Unit
            "06-connect" -> connecting=true
            else -> error("Unknown scene")
        }
    }
