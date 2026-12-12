on run
    local menuChoices, chosenItems, maintenanceCommand, resultText
    set menuChoices to {"修复 TUN 服务", "应急解除网络保护", "卸载 Qv2ray AIO"}
    set chosenItems to choose from list menuChoices with title "Qv2ray AIO 维护工具" with prompt "请选择操作。修复或卸载前，请先退出 Qv2ray AIO。"
    if chosenItems is false then return
    set maintenanceCommand to "repair"
    if item 1 of chosenItems is "应急解除网络保护" then set maintenanceCommand to "recover"
    if item 1 of chosenItems is "卸载 Qv2ray AIO" then
        display dialog "移除 AIO 应用与后台服务，并解除 AIO 网络保护？节点与订阅将保留。" buttons {"取消", "卸载"} default button "取消" cancel button "取消"
        set maintenanceCommand to "uninstall"
    end if
    try
        set resultText to do shell script ("/Library/PrivilegedHelperTools/org.qv2ray.aio/current/qv2ray-aio-maintain " & maintenanceCommand) with administrator privileges
        if resultText is "" then set resultText to "操作已完成。"
        display dialog resultText buttons {"完成"} default button "完成"
    on error detail number code
        if code is not -128 then display dialog detail buttons {"关闭"} default button "关闭" with icon caution
    end try
end run
