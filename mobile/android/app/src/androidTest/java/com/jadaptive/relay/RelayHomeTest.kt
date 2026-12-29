// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import org.junit.Rule
import org.junit.Test

class RelayHomeTest {
    @get:Rule val ui=createComposeRule()

    @Test fun policyLinksBeforePairing() {
        var selected:RelayPage?=null
        ui.setContent { RelayMenu(canConnect=false,openPage={selected=it}) { error("Unexpected pairing") } }
        for ((label,path) in listOf("Privacy Policy" to "privacy", "Account & Data Deletion" to "data-deletion")) {
            ui.onNodeWithContentDescription("Relay menu").performClick()
            ui.onNodeWithText("Connect another relay").assertDoesNotExist()
            ui.onNodeWithText(label).performClick()
            ui.runOnIdle { check(selected?.url=="https://jadaptive.com/secure-relay/$path") }
        }
    }

    @Test fun workspaceStatusAndActions() {
        val state=mutableStateOf(LinkState.CONNECTED)
        val pin=Pin("fixture",cloud,"","","workspace","Workspace · hidden-id")
        var connect=false
        var setup=false
        ui.setContent {
            Column {
                RelayMenu { connect=true }
                RelayCard(pin,state.value,"Test workspace","Test phone",listOf("Development"),"Google · test@example.org",true,
                    setup={ setup=true },remove={ error("Unexpected removal") })
            }
        }
        ui.onNodeWithText("Test workspace").assertIsDisplayed()
        ui.onNodeWithText("Test phone").assertIsDisplayed()
        ui.onNodeWithText("Connected").assertIsDisplayed()
        ui.onNodeWithText("Node · Development").assertIsDisplayed()
        ui.onNodeWithText("Google · test@example.org").assertIsDisplayed()
        ui.onNodeWithText("hidden-id",substring=true).assertDoesNotExist()
        ui.onNodeWithText("Remove connection").assertDoesNotExist()
        ui.onNodeWithText("Finish setup").assertDoesNotExist()
        ui.onNodeWithText("Connect another relay").assertDoesNotExist()
        ui.onNodeWithContentDescription("Relay menu").performClick()
        ui.onNodeWithText("Connect another relay").performClick()
        ui.runOnIdle { check(connect); state.value=LinkState.EMPTY }
        ui.onNodeWithText("No nodes assigned").assertIsDisplayed()
        ui.onNodeWithText("Connected").assertDoesNotExist()
        ui.runOnIdle { state.value=LinkState.SETUP }
        ui.onNode(hasText("Finish setup") and hasClickAction()).performClick()
        ui.runOnIdle { check(setup) }
    }
}
