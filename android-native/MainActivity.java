package com.sheldon.ittools;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(SheldonNetworkPlugin.class);
        super.onCreate(savedInstanceState);
    }
}
