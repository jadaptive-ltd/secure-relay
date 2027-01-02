// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import androidx.biometric.BiometricManager.*
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import org.junit.Assert.*
import org.junit.Test

class ResponseAuthenticatorTest {
    @Test fun prefersStrongAndUsesOtherEnrolledBiometrics() {
        assertEquals(BIOMETRIC_STRONG, responseAuthenticator { BIOMETRIC_SUCCESS })
        assertEquals(BIOMETRIC_WEAK, responseAuthenticator {
            if (it == BIOMETRIC_STRONG) BIOMETRIC_ERROR_NONE_ENROLLED else BIOMETRIC_SUCCESS
        })
    }

    @Test fun onlySkipsAbsentBiometrics() {
        assertEquals(0, responseAuthenticator { BIOMETRIC_ERROR_NONE_ENROLLED })
        assertEquals(0, responseAuthenticator { BIOMETRIC_ERROR_NO_HARDWARE })
        assertNull(responseAuthenticator { BIOMETRIC_ERROR_HW_UNAVAILABLE })
        assertNull(responseAuthenticator { BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED })
        assertNull(responseAuthenticator { BIOMETRIC_STATUS_UNKNOWN })
        assertNull(responseAuthenticator {
            if (it == BIOMETRIC_STRONG) BIOMETRIC_ERROR_NO_HARDWARE else BIOMETRIC_ERROR_HW_UNAVAILABLE
        })
    }
}
