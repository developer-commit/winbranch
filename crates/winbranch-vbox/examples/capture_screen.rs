use std::{env, fs, path::PathBuf};
use winbranch_vbox::VirtualBox;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = env::args_os().skip(1);
    let machine_id = arguments.next().ok_or("machine UUID is required")?;
    let output = PathBuf::from(arguments.next().ok_or("output PNG path is required")?);
    let vbox = VirtualBox::connect()?;
    let state = vbox.machine_state(&machine_id.to_string_lossy())?;
    eprintln!(
        "machine={} state_code={} powered_off={} saved={} running={}",
        state.machine.id, state.state_code, state.powered_off, state.saved, state.running
    );
    let capture = vbox.capture_primary_screen_png(&machine_id.to_string_lossy())?;
    fs::write(&output, &capture.png)?;
    println!("{}x{} {}", capture.width, capture.height, output.display());
    Ok(())
}
