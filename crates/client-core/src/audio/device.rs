use cpal::Device;
use cpal::traits::{DeviceTrait, HostTrait};

pub fn list_audio_devices() -> (Vec<String>, Vec<String>) {
    let host = cpal::default_host();
    let inputs = host
        .input_devices()
        .map(|devs| {
            devs.filter_map(|d| d.description().ok().map(|desc| desc.name().to_string()))
                .collect()
        })
        .unwrap_or_default();
    let outputs = host
        .output_devices()
        .map(|devs| {
            devs.filter_map(|d| d.description().ok().map(|desc| desc.name().to_string()))
                .collect()
        })
        .unwrap_or_default();
    (inputs, outputs)
}

pub fn pick_input_device(host: &cpal::Host, name: Option<&str>) -> Option<Device> {
    if let Some(target) = name
        && let Ok(mut devs) = host.input_devices()
        && let Some(found) = devs.find(|d| d.description().is_ok_and(|x| x.name() == target))
    {
        return Some(found);
    }
    host.default_input_device()
}

pub fn pick_output_device(host: &cpal::Host, name: Option<&str>) -> Option<Device> {
    if let Some(target) = name
        && let Ok(mut devs) = host.output_devices()
        && let Some(found) = devs.find(|d| d.description().is_ok_and(|x| x.name() == target))
    {
        return Some(found);
    }
    host.default_output_device()
}
